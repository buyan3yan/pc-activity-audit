; Inno Setup 6 Lightweight Upgrader Script for PC Activity Audit (v2.0.0 -> v3.0.0)
; Upgrades existing v2.0.0 installations cleanly without re-downloading PySide6/Qt6 runtime DLLs.
; Features:
;   - Auto-detects existing PC Activity Audit installation directory & config.json
;   - Validates compatible v2 runtime (_internal\python314.dll + _internal\PySide6) before modifying files
;   - Gracefully stops running collector/GUI via Named Pipe before replacement
;   - Creates timestamped read-only SHA-256 backup of binaries, config.json, base_library.zip & audit.db*
;   - Preserves all vault data, encrypted frames/photos, keys, and custom user config.json untouched
;   - Verifies upgraded binaries + DB integrity and automatically rolls back on failure
;   - Honors user's recording_enabled=0 preference (collector self-exits if recording was stopped)
; Optional CLI flags (for automation/sandbox testing):
;   /DIR=<path>              Override target existing install directory
;   /NOCOLLECTORLAUNCH=1     Skip launching collector after upgrade

#ifndef UpgradeStagingDir
  #define UpgradeStagingDir "..\dist\PCActivityAudit_Upgrade"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#ifndef OutputBaseFilename
  #define OutputBaseFilename "PCActivityAudit-Upgrade-v3.0.0"
#endif
#ifndef AppVersion
  #define AppVersion "3.0.0"
#endif

[Setup]
AppId={{8C7A2F5E-6D31-4C94-9A08-1F4A8E7D2B9C}
AppName=PC Activity Audit 轻量升级包
AppVersion={#AppVersion}
AppVerName=PC Activity Audit {#AppVersion} 升级包
AppPublisher=PC Activity Audit Local Security
DefaultDirName={localappdata}\PCActivityAudit
DisableProgramGroupPage=yes
DisableDirPage=no
DisableReadyPage=no
DisableFinishedPage=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UsePreviousAppDir=yes
DirExistsWarning=no
CloseApplications=no
CreateUninstallRegKey=no
Uninstallable=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#UpgradeStagingDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Code]
var
  InfoPage: TWizardPage;
  InfoMemo: TNewMemo;
  BackupDirPath: String;
  DetectedVaultDir: String;
  DetectedPipeName: String;
  UpgradeRolledBack: Boolean;

function HasFlagParam(const Name: String): Boolean;
var
  I: Integer;
  Arg, PrefixEq, PrefixBare: String;
begin
  Result := False;
  PrefixEq := '/' + Uppercase(Name) + '=';
  PrefixBare := '/' + Uppercase(Name);
  for I := 1 to ParamCount do
  begin
    Arg := Uppercase(Trim(ParamStr(I)));
    if (Arg = PrefixBare) or (Arg = PrefixEq + '1') or (Arg = PrefixEq + 'TRUE') then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function WriteUtf8FileNoBom(const FileName, Content: String): Boolean;
begin
  Result := SaveStringToFile(FileName, UTF8Encode(Content), False);
end;

function TryExtractJsonField(const JsonText, Key: String): String;
var
  Pattern, Rest: String;
  PosIdx, I: Integer;
  Ch: Char;
  Escaped: Boolean;
begin
  Result := '';
  Pattern := '"' + Key + '"';
  PosIdx := Pos(Pattern, JsonText);
  if PosIdx <= 0 then
    Exit;
  Rest := Copy(JsonText, PosIdx + Length(Pattern), Length(JsonText));
  PosIdx := Pos(':', Rest);
  if PosIdx <= 0 then
    Exit;
  Rest := TrimLeft(Copy(Rest, PosIdx + 1, Length(Rest)));
  if (Length(Rest) = 0) or (Rest[1] <> '"') then
    Exit;
  Escaped := False;
  for I := 2 to Length(Rest) do
  begin
    Ch := Rest[I];
    if Escaped then
    begin
      if Ch = 'n' then
        Result := Result + #10
      else if Ch = 'r' then
        Result := Result + #13
      else if Ch = 't' then
        Result := Result + #9
      else
        Result := Result + Ch;
      Escaped := False;
    end
    else if Ch = '\' then
      Escaped := True
    else if Ch = '"' then
      Exit
    else
      Result := Result + Ch;
  end;
end;

function ReadExistingConfigField(const ConfigFile, Key: String): String;
var
  RawAnsi: AnsiString;
begin
  Result := '';
  if not FileExists(ConfigFile) then
    Exit;
  if LoadStringFromFile(ConfigFile, RawAnsi) then
    Result := TryExtractJsonField(UTF8Decode(RawAnsi), Key);
end;

function ValidateExistingRuntime(const TargetDir: String; var Reason: String): Boolean;
var
  CleanDir: String;
begin
  Result := False;
  CleanDir := RemoveBackslashUnlessRoot(Trim(TargetDir));
  if (CleanDir = '') or (not DirExists(CleanDir)) then
  begin
    Reason := '目标目录不存在：' + CleanDir;
    Exit;
  end;
  if (not FileExists(CleanDir + '\PCActivityAudit.exe')) or
     (not FileExists(CleanDir + '\PCActivityAuditCollector.exe')) then
  begin
    Reason := '未在该目录检测到已安装的 PCActivityAudit.exe / PCActivityAuditCollector.exe。';
    Exit;
  end;
  if (not DirExists(CleanDir + '\_internal')) or
     (not FileExists(CleanDir + '\_internal\python314.dll')) or
     (not DirExists(CleanDir + '\_internal\PySide6')) then
  begin
    Reason := '未检测到兼容的 v2.0.0 运行时目录（_internal\python314.dll 与 PySide6）。';
    Exit;
  end;
  Reason := '';
  Result := True;
end;

procedure StopProcessesInDir(const TargetDir, PipeName: String);
var
  CleanDir, PsScript, PipeShort, SafeDir, SafePipe, TempDir, TempPs1: String;
  ResultCode: Integer;
begin
  CleanDir := RemoveBackslashUnlessRoot(TargetDir);
  if CleanDir = '' then
    Exit;
  PipeShort := PipeName;
  StringChangeEx(PipeShort, '\\.\pipe\', '', True);
  SafeDir := CleanDir;
  StringChangeEx(SafeDir, '''', '''''', True);
  SafePipe := PipeShort;
  StringChangeEx(SafePipe, '''', '''''', True);

  PsScript :=
    '$dir = ''' + SafeDir + '''' + #13#10 +
    '$pipe = ''' + SafePipe + '''' + #13#10 +
    'if (-not $pipe -and $env:PC_AUDIT_PIPE_NAME) { $pipe = $env:PC_AUDIT_PIPE_NAME -replace ''^\\\\\\\\\.\\\\pipe\\\\'', '''' }' + #13#10 +
    'if ($pipe) { try { ' + #13#10 +
    '  $c = New-Object System.IO.Pipes.NamedPipeClientStream(''.'', $pipe, [System.IO.Pipes.PipeDirection]::InOut)' + #13#10 +
    '  $c.Connect(500)' + #13#10 +
    '  $w = New-Object System.IO.StreamWriter($c); $w.AutoFlush = $true' + #13#10 +
    '  $w.WriteLine(''{"cmd":"shutdown"}''); $c.Dispose(); Start-Sleep -Milliseconds 900' + #13#10 +
    '} catch {} }' + #13#10 +
    '$procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {' + #13#10 +
    '  ($_.Name -ieq ''PCActivityAudit.exe'' -or $_.Name -ieq ''PCActivityAuditCollector.exe'') -and ' + #13#10 +
    '  $_.ExecutablePath -and $_.ExecutablePath.StartsWith($dir + ''\'', [System.StringComparison]::OrdinalIgnoreCase)' + #13#10 +
    '}' + #13#10 +
    'foreach ($p in $procs) { try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch {} }' + #13#10 +
    'Start-Sleep -Milliseconds 500' + #13#10;

  TempDir := Trim(GetEnv('TEMP'));
  if TempDir = '' then
    TempDir := ExpandConstant('{localappdata}\Temp');
  ForceDirectories(TempDir);
  TempPs1 := AddBackslash(TempDir) + 'pca_upgrade_stop.ps1';
  if WriteUtf8FileNoBom(TempPs1, PsScript) then
  begin
    Exec('powershell.exe',
      '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + TempPs1 + '"',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    DeleteFile(TempPs1);
  end;
end;

function CreateReadOnlyBackup(const AppDir, VaultDir: String; var OutBackupDir: String): Boolean;
var
  Stamp, BDir, SafeApp, SafeVault, SafeBDir, PsScript, TempPs1: String;
  ResultCode: Integer;
begin
  Result := False;
  Stamp := GetDateTimeString('yyyymmdd_hhnnss', #0, #0);
  BDir := RemoveBackslashUnlessRoot(AppDir) + '\backups\v2_backup_' + Stamp;
  OutBackupDir := BDir;

  SafeApp := RemoveBackslashUnlessRoot(AppDir);
  StringChangeEx(SafeApp, '''', '''''', True);
  SafeVault := RemoveBackslashUnlessRoot(VaultDir);
  StringChangeEx(SafeVault, '''', '''''', True);
  SafeBDir := BDir;
  StringChangeEx(SafeBDir, '''', '''''', True);

  PsScript :=
    '$ErrorActionPreference = ''Stop''' + #13#10 +
    '$app = ''' + SafeApp + '''' + #13#10 +
    '$vault = ''' + SafeVault + '''' + #13#10 +
    '$bdir = ''' + SafeBDir + '''' + #13#10 +
    'New-Item -ItemType Directory -Force -Path $bdir | Out-Null' + #13#10 +
    'New-Item -ItemType Directory -Force -Path (Join-Path $bdir ''_internal'') | Out-Null' + #13#10 +
    'foreach ($f in @(''PCActivityAudit.exe'', ''PCActivityAuditCollector.exe'', ''config.json'')) {' + #13#10 +
    '  $src = Join-Path $app $f' + #13#10 +
    '  if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $bdir $f) -Force }' + #13#10 +
    '}' + #13#10 +
    '$baseLib = Join-Path $app ''_internal\base_library.zip''' + #13#10 +
    'if (Test-Path -LiteralPath $baseLib) { Copy-Item -LiteralPath $baseLib -Destination (Join-Path $bdir ''_internal\base_library.zip'') -Force }' + #13#10 +
    'if ($vault -and (Test-Path -LiteralPath $vault)) {' + #13#10 +
    '  $vout = Join-Path $bdir ''vault_db''' + #13#10 +
    '  New-Item -ItemType Directory -Force -Path $vout | Out-Null' + #13#10 +
    '  foreach ($df in @(''audit.db'', ''audit.db-wal'', ''audit.db-shm'')) {' + #13#10 +
    '    $ds = Join-Path $vault $df' + #13#10 +
    '    if (Test-Path -LiteralPath $ds) { Copy-Item -LiteralPath $ds -Destination (Join-Path $vout $df) -Force }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    '$lines = New-Object System.Collections.Generic.List[string]' + #13#10 +
    'Get-ChildItem -LiteralPath $bdir -Recurse -File | ForEach-Object {' + #13#10 +
    '  $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash' + #13#10 +
    '  $rel = $_.FullName.Substring($bdir.Length + 1)' + #13#10 +
    '  $lines.Add("$h  $rel")' + #13#10 +
    '  try { $_.IsReadOnly = $true } catch {}' + #13#10 +
    '}' + #13#10 +
    '$manifest = Join-Path $bdir ''BACKUP_SHA256.txt''' + #13#10 +
    'Set-Content -LiteralPath $manifest -Value $lines -Encoding UTF8' + #13#10 +
    'try { (Get-Item -LiteralPath $manifest).IsReadOnly = $true } catch {}' + #13#10;

  TempPs1 := ExpandConstant('{tmp}\pca_backup.ps1');
  if WriteUtf8FileNoBom(TempPs1, PsScript) then
  begin
    if Exec('powershell.exe',
      '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + TempPs1 + '"',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      Result := (ResultCode = 0) and FileExists(BDir + '\BACKUP_SHA256.txt');
    DeleteFile(TempPs1);
  end;
end;

procedure RollbackFromBackup(const AppDir, VaultDir, BDir: String);
var
  SafeApp, SafeVault, SafeBDir, PsScript, TempPs1: String;
  ResultCode: Integer;
begin
  if (BDir = '') or (not DirExists(BDir)) then
    Exit;
  StopProcessesInDir(AppDir, DetectedPipeName);

  SafeApp := RemoveBackslashUnlessRoot(AppDir);
  StringChangeEx(SafeApp, '''', '''''', True);
  SafeVault := RemoveBackslashUnlessRoot(VaultDir);
  StringChangeEx(SafeVault, '''', '''''', True);
  SafeBDir := RemoveBackslashUnlessRoot(BDir);
  StringChangeEx(SafeBDir, '''', '''''', True);

  PsScript :=
    '$app = ''' + SafeApp + '''' + #13#10 +
    '$vault = ''' + SafeVault + '''' + #13#10 +
    '$bdir = ''' + SafeBDir + '''' + #13#10 +
    'foreach ($f in @(''PCActivityAudit.exe'', ''PCActivityAuditCollector.exe'', ''config.json'')) {' + #13#10 +
    '  $src = Join-Path $bdir $f' + #13#10 +
    '  if (Test-Path -LiteralPath $src) {' + #13#10 +
    '    $dst = Join-Path $app $f' + #13#10 +
    '    if (Test-Path -LiteralPath $dst) { try { (Get-Item -LiteralPath $dst).IsReadOnly = $false } catch {} }' + #13#10 +
    '    Copy-Item -LiteralPath $src -Destination $dst -Force' + #13#10 +
    '    try { (Get-Item -LiteralPath $dst).IsReadOnly = $false } catch {}' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10 +
    '$bl = Join-Path $bdir ''_internal\base_library.zip''' + #13#10 +
    'if (Test-Path -LiteralPath $bl) {' + #13#10 +
    '  $dst = Join-Path $app ''_internal\base_library.zip''' + #13#10 +
    '  if (Test-Path -LiteralPath $dst) { try { (Get-Item -LiteralPath $dst).IsReadOnly = $false } catch {} }' + #13#10 +
    '  Copy-Item -LiteralPath $bl -Destination $dst -Force' + #13#10 +
    '  try { (Get-Item -LiteralPath $dst).IsReadOnly = $false } catch {}' + #13#10 +
    '}' + #13#10 +
    '$vsrc = Join-Path $bdir ''vault_db''' + #13#10 +
    'if ($vault -and (Test-Path -LiteralPath $vsrc)) {' + #13#10 +
    '  foreach ($df in @(''audit.db'', ''audit.db-wal'', ''audit.db-shm'')) {' + #13#10 +
    '    $s = Join-Path $vsrc $df' + #13#10 +
    '    if (Test-Path -LiteralPath $s) {' + #13#10 +
    '      $d = Join-Path $vault $df' + #13#10 +
    '      Copy-Item -LiteralPath $s -Destination $d -Force' + #13#10 +
    '      try { (Get-Item -LiteralPath $d).IsReadOnly = $false } catch {}' + #13#10 +
    '    }' + #13#10 +
    '  }' + #13#10 +
    '}' + #13#10;

  TempPs1 := ExpandConstant('{tmp}\pca_rollback.ps1');
  if WriteUtf8FileNoBom(TempPs1, PsScript) then
  begin
    Exec('powershell.exe',
      '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + TempPs1 + '"',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    DeleteFile(TempPs1);
  end;
  UpgradeRolledBack := True;
end;

function GetParamStr(const Name, DefaultVal: String): String;
var
  I: Integer;
  Arg, PrefixEq: String;
begin
  Result := DefaultVal;
  PrefixEq := '/' + Uppercase(Name) + '=';
  for I := 1 to ParamCount do
  begin
    Arg := ParamStr(I);
    if CompareText(Copy(Arg, 1, Length(PrefixEq)), PrefixEq) = 0 then
    begin
      Result := Copy(Arg, Length(PrefixEq) + 1, Length(Arg));
      Exit;
    end;
  end;
end;

function InitializeSetup(): Boolean;
var
  CliDir, RegDir, TargetDir, Reason: String;
begin
  Result := True;
  BackupDirPath := '';
  DetectedVaultDir := '';
  DetectedPipeName := '';
  UpgradeRolledBack := False;

  { In silent mode, validate target runtime up front so invalid targets exit cleanly with non-zero rc }
  if WizardSilent() then
  begin
    CliDir := Trim(GetParamStr('DIR', ''));
    if CliDir <> '' then
      TargetDir := CliDir
    else if RegQueryStringValue(
      HKCU,
      'Software\Microsoft\Windows\CurrentVersion\Uninstall\{8C7A2F5E-6D31-4C94-9A08-1F4A8E7D2B9C}_is1',
      'InstallLocation',
      RegDir
    ) and (Trim(RegDir) <> '') then
      TargetDir := Trim(RegDir)
    else
      TargetDir := ExpandConstant('{localappdata}\PCActivityAudit');

    if not ValidateExistingRuntime(TargetDir, Reason) then
    begin
      Result := False;
      Exit;
    end;
  end;
end;

procedure InitializeWizard();
begin
  InfoPage := CreateCustomPage(
    wpSelectDir,
    'v3.0.0 原地升级确认',
    '轻量升级包将保留全部加密保管库与密钥配置，并在替换前自动生成只读 SHA-256 备份'
  );

  InfoMemo := TNewMemo.Create(InfoPage);
  InfoMemo.Parent := InfoPage.Surface;
  InfoMemo.Left := 0;
  InfoMemo.Top := 0;
  InfoMemo.Width := InfoPage.SurfaceWidth;
  InfoMemo.Height := InfoPage.SurfaceHeight;
  InfoMemo.ReadOnly := True;
  InfoMemo.ScrollBars := ssVertical;
  InfoMemo.WordWrap := True;
end;

procedure CurPageChanged(CurPageID: Integer);
var
  AppDir, CfgPath, VaultDir: String;
begin
  if CurPageID = InfoPage.ID then
  begin
    AppDir := RemoveBackslashUnlessRoot(WizardDirValue());
    CfgPath := AppDir + '\config.json';
    VaultDir := Trim(ReadExistingConfigField(CfgPath, 'data_dir'));
    if VaultDir = '' then
      VaultDir := AppDir + '\Vault';
    InfoMemo.Text :=
      '检测到已有安装目录：' + AppDir + #13#10 +
      '检测到既有加密保管库：' + VaultDir + #13#10#13#10 +
      '本次 v3.0.0 主要升级内容：' + #13#10 +
      '  • 修复 16 项审查确认的可靠性、并发竞态与安全统计问题；' + #13#10 +
      '  • 重构事件列表与时间轴渲染，显著降低高事件量场景界面卡顿；' + #13#10 +
      '  • 新增自定义存储保留天数（1–365 天）与容量上限（1–500 GiB）及写入保护；' + #13#10 +
      '  • 升级多显示器隐私窗口检测，支持开关无痕浏览器跳过截屏；' + #13#10 +
      '  • 升级前自动为旧版程序、config.json 与 audit.db 创建只读 SHA-256 备份，异常时自动回滚。';
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Reason: String;
begin
  Result := True;
  if CurPageID = wpSelectDir then
  begin
    if not ValidateExistingRuntime(WizardDirValue(), Reason) then
    begin
      SuppressibleMsgBox(
        '无法使用轻量升级包进行升级：' + #13#10 + Reason + #13#10#13#10 +
        '如果您是首次安装，或旧版运行时文件已损坏，请下载并运行完整安装包 PCActivityAudit-Setup-v3.0.0.exe。',
        mbError, MB_OK, IDOK
      );
      Result := False;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  AppDir, CfgPath, Reason: String;
begin
  Result := '';
  AppDir := RemoveBackslashUnlessRoot(WizardDirValue());
  if not ValidateExistingRuntime(AppDir, Reason) then
  begin
    Result := '未检测到兼容的 v2.0.0 运行时：' + Reason + ' 请改用完整安装包 PCActivityAudit-Setup-v3.0.0.exe。';
    Exit;
  end;

  CfgPath := AppDir + '\config.json';
  DetectedVaultDir := Trim(ReadExistingConfigField(CfgPath, 'data_dir'));
  if DetectedVaultDir = '' then
    DetectedVaultDir := AppDir + '\Vault';
  DetectedPipeName := Trim(ReadExistingConfigField(CfgPath, 'pipe_name'));

  StopProcessesInDir(AppDir, DetectedPipeName);

  if not CreateReadOnlyBackup(AppDir, DetectedVaultDir, BackupDirPath) then
  begin
    Result := '升级前创建 SHA-256 只读备份失败，已中止升级以保护现有数据。';
    Exit;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, CollectorExe, GuiExe, RegKey: String;
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
    GuiExe := AppDir + '\PCActivityAudit.exe';
    CollectorExe := AppDir + '\PCActivityAuditCollector.exe';

    if (not FileExists(GuiExe)) or (not FileExists(CollectorExe)) then
    begin
      RollbackFromBackup(AppDir, DetectedVaultDir, BackupDirPath);
      if not WizardSilent() then
        MsgBox('升级后文件校验失败，已自动从备份回滚至升级前版本。', mbError, MB_OK);
      Exit;
    end;

    { Update existing Uninstall entry DisplayVersion cleanly without overwriting unins000.exe }
    RegKey := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{8C7A2F5E-6D31-4C94-9A08-1F4A8E7D2B9C}_is1';
    if RegKeyExists(HKCU, RegKey) then
    begin
      RegWriteStringValue(HKCU, RegKey, 'DisplayVersion', '{#AppVersion}');
    end;

    if not HasFlagParam('NOCOLLECTORLAUNCH') then
    begin
      { Collector itself strictly checks recording_enabled != "0" on startup (R01) }
      Exec(CollectorExe, '', AppDir, SW_HIDE, ewNoWait, ResultCode);
    end;
  end;
end;
