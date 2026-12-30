; Inno Setup 6 Script for PC Activity Audit (Self-Contained Native Desktop App)
; Supports isolation parameters for sandbox verification:
;   /TASKNAME=<name>            (default: PCActivityAuditDaemon)
;   /NOAUTORUN=1                (skip Scheduled Task registration & collector launch)
;   /SHORTCUTSUFFIX=<suffix>    (default: empty)
;   /VAULTDIR=<path>            (default: {localappdata}\PCActivityAudit\Vault)
;   /ACCEPTCONSENT=1            (required for /SILENT or /VERYSILENT)
;   /NOCOLLECTORLAUNCH=1        (skip launching collector at end of setup)
; Uninstaller supports:
;   /PURGEVAULT                 (also delete VaultDir on uninstall; default preserves user data)

#ifndef StagingDir
  #define StagingDir "..\dist\PCActivityAudit"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#ifndef OutputBaseFilename
  #define OutputBaseFilename "PCActivityAudit-Setup-v3.0.0"
#endif
#ifndef AppVersion
  #define AppVersion "3.0.0"
#endif

[Setup]
AppId={{8C7A2F5E-6D31-4C94-9A08-1F4A8E7D2B9C}
AppName=PC Activity Audit
AppVersion={#AppVersion}
AppVerName=PC Activity Audit {#AppVersion}
AppPublisher=PC Activity Audit Local Security
DefaultDirName={localappdata}\PCActivityAudit
DefaultGroupName=PC Activity Audit
DisableProgramGroupPage=yes
DisableDirPage=no
DisableReadyPage=no
DisableFinishedPage=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
UsePreviousAppDir=yes
DirExistsWarning=no
CloseApplications=no
UninstallDisplayName=PC Activity Audit
UninstallDisplayIcon={app}\PCActivityAudit.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#StagingDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\{code:GetShortcutBaseName}"; Filename: "{app}\PCActivityAudit.exe"; WorkingDir: "{app}"
Name: "{userdesktop}\{code:GetShortcutBaseName}"; Filename: "{app}\PCActivityAudit.exe"; WorkingDir: "{app}"

[UninstallDelete]
Type: files; Name: "{app}\config.json"
Type: filesandordirs; Name: "{app}\_internal"
Type: dirifempty; Name: "{app}"

[Code]
var
  ConsentPage: TWizardPage;
  ConsentMemo: TNewMemo;
  ConsentCheckBox: TNewCheckBox;
  OptionsPage: TWizardPage;
  VaultLabel: TNewStaticText;
  VaultEdit: TNewEdit;
  VaultBrowseBtn: TNewButton;
  AutoStartCheckBox: TNewCheckBox;
  AutoStartHint: TNewStaticText;
  InitializedVaultDir: Boolean;
  PreservedMirrorPath: String;
  UninstallVaultDir: String;
  UninstallMirrorLog: String;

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

function GetTaskName(): String;
begin
  Result := Trim(GetParamStr('TASKNAME', 'PCActivityAuditDaemon'));
  if Result = '' then
    Result := 'PCActivityAuditDaemon';
end;

function GetShortcutSuffix(): String;
begin
  Result := GetParamStr('SHORTCUTSUFFIX', '');
end;

function GetShortcutBaseName(Param: String): String;
begin
  Result := 'PC Activity Audit' + GetShortcutSuffix();
end;

function JsonEscape(const S: String): String;
var
  I: Integer;
  Ch: Char;
begin
  Result := '';
  for I := 1 to Length(S) do
  begin
    Ch := S[I];
    if Ch = '\' then
      Result := Result + '\\'
    else if Ch = '"' then
      Result := Result + '\"'
    else if Ch = #13 then
      Result := Result + '\r'
    else if Ch = #10 then
      Result := Result + '\n'
    else if Ch = #9 then
      Result := Result + '\t'
    else
      Result := Result + Ch;
  end;
end;

function XmlEscape(const S: String): String;
begin
  Result := S;
  StringChangeEx(Result, '&', '&amp;', True);
  StringChangeEx(Result, '<', '&lt;', True);
  StringChangeEx(Result, '>', '&gt;', True);
  StringChangeEx(Result, '"', '&quot;', True);
  StringChangeEx(Result, '''', '&apos;', True);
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

function WriteUtf8FileNoBom(const FileName, Content: String): Boolean;
begin
  Result := SaveStringToFile(FileName, UTF8Encode(Content), False);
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
    '  $c.Connect(400)' + #13#10 +
    '  $w = New-Object System.IO.StreamWriter($c); $w.AutoFlush = $true' + #13#10 +
    '  $w.WriteLine(''{"cmd":"shutdown"}''); $c.Dispose(); Start-Sleep -Milliseconds 700' + #13#10 +
    '} catch {} }' + #13#10 +
    '$procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {' + #13#10 +
    '  ($_.Name -ieq ''PCActivityAudit.exe'' -or $_.Name -ieq ''PCActivityAuditCollector.exe'') -and ' + #13#10 +
    '  $_.ExecutablePath -and $_.ExecutablePath.StartsWith($dir + ''\'', [System.StringComparison]::OrdinalIgnoreCase)' + #13#10 +
    '}' + #13#10 +
    'foreach ($p in $procs) { try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch {} }' + #13#10 +
    'Start-Sleep -Milliseconds 400' + #13#10;

  TempDir := Trim(GetEnv('TEMP'));
  if TempDir = '' then
    TempDir := Trim(GetEnv('TMP'));
  if TempDir = '' then
    TempDir := ExpandConstant('{localappdata}\Temp');
  ForceDirectories(TempDir);
  TempPs1 := AddBackslash(TempDir) + 'pca_stop.ps1';
  if WriteUtf8FileNoBom(TempPs1, PsScript) then
  begin
    Exec('powershell.exe',
      '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + TempPs1 + '"',
      '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    DeleteFile(TempPs1);
  end;
end;

function CreateScheduledTaskFromXml(const TaskName, CollectorExe, WorkDir: String): Boolean;
var
  TempXml, XmlContent, UserDomain, UserName, UserIdStr: String;
  ResultCode: Integer;
begin
  Result := False;
  TempXml := ExpandConstant('{tmp}\pca_task.xml');
  UserDomain := Trim(GetEnv('USERDOMAIN'));
  UserName := Trim(ExpandConstant('{username}'));
  if (UserDomain <> '') and (UserName <> '') then
    UserIdStr := UserDomain + '\' + UserName
  else
    UserIdStr := UserName;

  XmlContent :=
    '<?xml version="1.0"?>' + #13#10 +
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">' + #13#10 +
    '  <Triggers>' + #13#10 +
    '    <LogonTrigger>' + #13#10 +
    '      <Enabled>true</Enabled>' + #13#10 +
    '      <UserId>' + XmlEscape(UserIdStr) + '</UserId>' + #13#10 +
    '    </LogonTrigger>' + #13#10 +
    '    <TimeTrigger>' + #13#10 +
    '      <Repetition>' + #13#10 +
    '        <Interval>PT5M</Interval>' + #13#10 +
    '        <StopAtDurationEnd>false</StopAtDurationEnd>' + #13#10 +
    '      </Repetition>' + #13#10 +
    '      <StartBoundary>2026-01-01T00:00:00</StartBoundary>' + #13#10 +
    '      <Enabled>true</Enabled>' + #13#10 +
    '    </TimeTrigger>' + #13#10 +
    '  </Triggers>' + #13#10 +
    '  <Principals>' + #13#10 +
    '    <Principal id="Author">' + #13#10 +
    '      <LogonType>InteractiveToken</LogonType>' + #13#10 +
    '      <RunLevel>LeastPrivilege</RunLevel>' + #13#10 +
    '    </Principal>' + #13#10 +
    '  </Principals>' + #13#10 +
    '  <Settings>' + #13#10 +
    '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>' + #13#10 +
    '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>' + #13#10 +
    '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>' + #13#10 +
    '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>' + #13#10 +
    '    <Enabled>true</Enabled>' + #13#10 +
    '    <Hidden>false</Hidden>' + #13#10 +
    '  </Settings>' + #13#10 +
    '  <Actions Context="Author">' + #13#10 +
    '    <Exec>' + #13#10 +
    '      <Command>' + XmlEscape(CollectorExe) + '</Command>' + #13#10 +
    '      <WorkingDirectory>' + XmlEscape(WorkDir) + '</WorkingDirectory>' + #13#10 +
    '    </Exec>' + #13#10 +
    '  </Actions>' + #13#10 +
    '</Task>' + #13#10;

  if WriteUtf8FileNoBom(TempXml, XmlContent) then
  begin
    if Exec('schtasks.exe', '/Create /XML "' + TempXml + '" /TN "' + TaskName + '" /F',
            '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      Result := (ResultCode = 0);
    DeleteFile(TempXml);
  end;
end;

procedure DeleteScheduledTask(const TaskName: String);
var
  ResultCode: Integer;
begin
  if Trim(TaskName) = '' then
    Exit;
  Exec('schtasks.exe', '/Delete /TN "' + TaskName + '" /F',
       '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  InitializedVaultDir := False;
  PreservedMirrorPath := '';
  if WizardSilent() and (not HasFlagParam('ACCEPTCONSENT')) then
  begin
    Result := False;
  end;
end;

procedure ConsentCheckClick(Sender: TObject);
begin
  if WizardForm.CurPageID = ConsentPage.ID then
    WizardForm.NextButton.Enabled := ConsentCheckBox.Checked;
end;

procedure VaultBrowseClick(Sender: TObject);
var
  ChosenDir: String;
begin
  ChosenDir := Trim(VaultEdit.Text);
  if BrowseForFolder('请选择审计加密保管库数据存储目录 (Vault Data Directory)：', ChosenDir, True) then
    VaultEdit.Text := ChosenDir;
end;

procedure InitializeWizard();
var
  ConsentText: String;
begin
  { 1. Mandatory Security Warning & Informed Consent Page BEFORE SelectDir / VaultDir }
  ConsentPage := CreateCustomPage(
    wpWelcome,
    '安全声明与知情同意',
    '在安装或继续之前，请仔细阅读并明确同意以下本地安全审计条款'
  );

  ConsentMemo := TNewMemo.Create(ConsentPage);
  ConsentMemo.Parent := ConsentPage.Surface;
  ConsentMemo.Left := 0;
  ConsentMemo.Top := 0;
  ConsentMemo.Width := ConsentPage.SurfaceWidth;
  ConsentMemo.Height := ConsentPage.SurfaceHeight - ScaleY(38);
  ConsentMemo.ReadOnly := True;
  ConsentMemo.ScrollBars := ssVertical;
  ConsentMemo.WordWrap := True;

  ConsentText :=
    '欢迎安装 PC Activity Audit（本地电脑安全审计终端 v3.0.0）。请确认以下重要安全与隐私原则：' + #13#10#13#10 +
    '1. 纯本地审计范围：' + #13#10 +
    '   本软件仅在您的本地计算机运行，用于记录前台窗口活动时间线、低频桌面画面变化帧' +
    '（采用 X25519 + AES-256-GCM 在内存中加密为 .jenc 后再落盘）、桌面/文档/下载目录文件变更、' +
    '文件复制路径、USB 外设插拔，以及规则触发时的本地摄像头内存加密抓拍。支持自定义保留天数与容量上限。' + #13#10#13#10 +
    '2. 严格隐私红线（绝不越界）：' + #13#10 +
    '   • 绝不安装键盘记录钩子（Zero Keylogging），绝不记录任何按键内容；' + #13#10 +
    '   • 后台采集绝不读取剪贴板文本或密码内容（Zero Clipboard Text Reading，仅读取 CF_HDROP 文件路径）；' + #13#10 +
    '   • 100% 纯本地运行：不包含 HTTP 网页服务端、不启动 Web 监听端口、不连接外网、无任何遥测上传；' + #13#10 +
    '   • 跨显示器检测可见密码管理器、网银及无痕浏览器窗口并自动跳过截屏。' + #13#10#13#10 +
    '3. 两级加密保管库责任：' + #13#10 +
    '   首次打开控制台时您需要设定“恢复主密钥”和“4 位快捷密码”。所有历史截图与抓拍仅凭您的主密钥解密；' +
    '请务必妥善备份恢复主密钥，若遗忘主密钥将无法恢复历史加密记录。' + #13#10#13#10 +
    '4. 自主控制与安全卸载：' + #13#10 +
    '   您可以随时在应用“安全与设置”中关闭开机自启、停止后台记录、深度锁定或清空数据；' +
    '若不同意以上条款，请点击“取消”退出安装（不会写入任何文件、任务或快捷方式）。';
  ConsentMemo.Text := ConsentText;

  ConsentCheckBox := TNewCheckBox.Create(ConsentPage);
  ConsentCheckBox.Parent := ConsentPage.Surface;
  ConsentCheckBox.Left := 0;
  ConsentCheckBox.Top := ConsentMemo.Top + ConsentMemo.Height + ScaleY(10);
  ConsentCheckBox.Width := ConsentPage.SurfaceWidth;
  ConsentCheckBox.Height := ScaleY(24);
  ConsentCheckBox.Caption := '我已阅读并完全理解上述安全提示，同意在本地安装并使用 PC Activity Audit';
  ConsentCheckBox.Checked := HasFlagParam('ACCEPTCONSENT');
  ConsentCheckBox.OnClick := @ConsentCheckClick;

  { 2. Post-SelectDir Vault Directory & AutoStart Options Page }
  OptionsPage := CreateCustomPage(
    wpSelectDir,
    '加密保管库目录与后台运行设置',
    '配置加密审计数据存储位置以及是否开启开机自动静默记录'
  );

  VaultLabel := TNewStaticText.Create(OptionsPage);
  VaultLabel.Parent := OptionsPage.Surface;
  VaultLabel.Left := 0;
  VaultLabel.Top := ScaleY(4);
  VaultLabel.Caption := '加密保管库数据目录 (Vault Data Directory)：';

  VaultEdit := TNewEdit.Create(OptionsPage);
  VaultEdit.Parent := OptionsPage.Surface;
  VaultEdit.Left := 0;
  VaultEdit.Top := VaultLabel.Top + VaultLabel.Height + ScaleY(6);
  VaultEdit.Width := OptionsPage.SurfaceWidth - ScaleX(88);
  VaultEdit.Text := '';

  VaultBrowseBtn := TNewButton.Create(OptionsPage);
  VaultBrowseBtn.Parent := OptionsPage.Surface;
  VaultBrowseBtn.Left := VaultEdit.Left + VaultEdit.Width + ScaleX(8);
  VaultBrowseBtn.Top := VaultEdit.Top - ScaleY(1);
  VaultBrowseBtn.Width := ScaleX(80);
  VaultBrowseBtn.Height := VaultEdit.Height + ScaleY(2);
  VaultBrowseBtn.Caption := '浏览...';
  VaultBrowseBtn.OnClick := @VaultBrowseClick;

  AutoStartCheckBox := TNewCheckBox.Create(OptionsPage);
  AutoStartCheckBox.Parent := OptionsPage.Surface;
  AutoStartCheckBox.Left := 0;
  AutoStartCheckBox.Top := VaultEdit.Top + VaultEdit.Height + ScaleY(24);
  AutoStartCheckBox.Width := OptionsPage.SurfaceWidth;
  AutoStartCheckBox.Height := ScaleY(24);
  AutoStartCheckBox.Caption := '开机自动静默启动后台记录 (推荐)';
  AutoStartCheckBox.Checked := not HasFlagParam('NOAUTORUN');

  AutoStartHint := TNewStaticText.Create(OptionsPage);
  AutoStartHint.Parent := OptionsPage.Surface;
  AutoStartHint.Left := ScaleX(20);
  AutoStartHint.Top := AutoStartCheckBox.Top + AutoStartCheckBox.Height + ScaleY(4);
  AutoStartHint.Width := OptionsPage.SurfaceWidth - ScaleX(20);
  AutoStartHint.WordWrap := True;
  AutoStartHint.Caption := '勾选后将在 Windows 任务计划程序中注册开机及 5 分钟保活任务；安装后可随时在应用“安全与设置”中一键开启或关闭。';
end;

procedure ResolveDefaultVaultAndMirror();
var
  CliVault, ExistingCfg, ExistingData, ExistingMirror: String;
begin
  CliVault := Trim(GetParamStr('VAULTDIR', ''));
  ExistingCfg := AddBackslash(WizardDirValue()) + 'config.json';
  ExistingData := Trim(ReadExistingConfigField(ExistingCfg, 'data_dir'));
  ExistingMirror := Trim(ReadExistingConfigField(ExistingCfg, 'mirror_log_path'));

  if CliVault <> '' then
    VaultEdit.Text := CliVault
  else if ExistingData <> '' then
    VaultEdit.Text := ExistingData
  else
    VaultEdit.Text := AddBackslash(WizardDirValue()) + 'Vault';

  if ExistingMirror <> '' then
    PreservedMirrorPath := ExistingMirror
  else
    PreservedMirrorPath := '';
end;

function GetEffectiveVaultDir(): String;
begin
  Result := Trim(VaultEdit.Text);
  if Result = '' then
  begin
    Result := Trim(GetParamStr('VAULTDIR', ''));
    if Result = '' then
      Result := AddBackslash(WizardDirValue()) + 'Vault';
  end;
  Result := RemoveBackslashUnlessRoot(Result);
end;

function GetEffectiveMirrorLogPath(): String;
var
  VaultDir, ParentDir: String;
begin
  if PreservedMirrorPath <> '' then
  begin
    Result := PreservedMirrorPath;
    Exit;
  end;
  VaultDir := GetEffectiveVaultDir();
  ParentDir := ExtractFileDir(VaultDir);
  if ParentDir = '' then
    ParentDir := VaultDir;
  Result := AddBackslash(ParentDir) + 'Mirror\audit_mirror.log';
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = ConsentPage.ID then
  begin
    WizardForm.NextButton.Enabled := ConsentCheckBox.Checked;
  end
  else if CurPageID = OptionsPage.ID then
  begin
    if not InitializedVaultDir then
    begin
      ResolveDefaultVaultAndMirror();
      InitializedVaultDir := True;
    end;
    WizardForm.NextButton.Enabled := True;
  end
  else
  begin
    WizardForm.NextButton.Enabled := True;
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = ConsentPage.ID then
  begin
    if not ConsentCheckBox.Checked then
    begin
      MsgBox('请先阅读并勾选“我已阅读并完全理解上述安全提示，同意在本地安装并使用 PC Activity Audit”。', mbInformation, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = OptionsPage.ID then
  begin
    if Trim(VaultEdit.Text) = '' then
    begin
      MsgBox('请指定有效的加密保管库数据目录。', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
var
  AutoTxt: String;
begin
  if not InitializedVaultDir then
  begin
    ResolveDefaultVaultAndMirror();
    InitializedVaultDir := True;
  end;
  if AutoStartCheckBox.Checked and (not HasFlagParam('NOAUTORUN')) then
    AutoTxt := '开启（计划任务：' + GetTaskName() + '）'
  else
    AutoTxt := '关闭（仅在打开主界面时按需运行）';

  Result := MemoDirInfo + NewLine + NewLine +
    '加密保管库目录:' + NewLine + Space + GetEffectiveVaultDir() + NewLine + NewLine +
    '开机自动静默后台记录:' + NewLine + Space + AutoTxt;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  TargetDir, ExistingCfg, PipeName: String;
begin
  Result := '';
  if not InitializedVaultDir then
  begin
    ResolveDefaultVaultAndMirror();
    InitializedVaultDir := True;
  end;
  TargetDir := WizardDirValue();
  ExistingCfg := AddBackslash(TargetDir) + 'config.json';
  PipeName := ReadExistingConfigField(ExistingCfg, 'pipe_name');
  StopProcessesInDir(TargetDir, PipeName);
end;

procedure RegisterPreviousData(PreviousDataKey: Integer);
begin
  SetPreviousData(PreviousDataKey, 'TaskName', GetTaskName());
  SetPreviousData(PreviousDataKey, 'VaultDir', GetEffectiveVaultDir());
  SetPreviousData(PreviousDataKey, 'MirrorLogPath', GetEffectiveMirrorLogPath());
  SetPreviousData(PreviousDataKey, 'ShortcutSuffix', GetShortcutSuffix());
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, VaultDir, MirrorLog, TaskName, ConfigPath, JsonText, CollectorExe: String;
  AutoRun: Boolean;
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
    VaultDir := GetEffectiveVaultDir();
    MirrorLog := GetEffectiveMirrorLogPath();
    TaskName := GetTaskName();
    ConfigPath := AppDir + '\config.json';

    ForceDirectories(VaultDir);
    ForceDirectories(ExtractFileDir(MirrorLog));

    JsonText :=
      '{' + #13#10 +
      '  "install_dir": "' + JsonEscape(AppDir) + '",' + #13#10 +
      '  "data_dir": "' + JsonEscape(VaultDir) + '",' + #13#10 +
      '  "mirror_log_path": "' + JsonEscape(MirrorLog) + '",' + #13#10 +
      '  "task_name": "' + JsonEscape(TaskName) + '"' + #13#10 +
      '}' + #13#10;
    WriteUtf8FileNoBom(ConfigPath, JsonText);

    AutoRun := AutoStartCheckBox.Checked and (not HasFlagParam('NOAUTORUN'));
    if AutoRun then
    begin
      CollectorExe := AppDir + '\PCActivityAuditCollector.exe';
      CreateScheduledTaskFromXml(TaskName, CollectorExe, AppDir);
      if not HasFlagParam('NOCOLLECTORLAUNCH') then
      begin
        Exec(CollectorExe, '', AppDir, SW_HIDE, ewNoWait, ResultCode);
      end;
    end;
  end;
end;

function IsUnsafePurgeDir(const DirPath: String): Boolean;
var
  Norm, Prof, LocalApp, RoamApp, WinDir, SysDrive, ProgF, ProgF86: String;
begin
  Result := True;
  Norm := Uppercase(RemoveBackslashUnlessRoot(Trim(DirPath)));
  if (Norm = '') or (Length(Norm) <= 3) then
    Exit;

  Prof := Uppercase(RemoveBackslashUnlessRoot(Trim(GetEnv('USERPROFILE'))));
  LocalApp := Uppercase(RemoveBackslashUnlessRoot(Trim(GetEnv('LOCALAPPDATA'))));
  RoamApp := Uppercase(RemoveBackslashUnlessRoot(Trim(GetEnv('APPDATA'))));
  WinDir := Uppercase(RemoveBackslashUnlessRoot(Trim(GetEnv('WINDIR'))));
  SysDrive := Uppercase(RemoveBackslashUnlessRoot(Trim(GetEnv('SYSTEMDRIVE'))));
  ProgF := Uppercase(RemoveBackslashUnlessRoot(Trim(GetEnv('PROGRAMFILES'))));
  ProgF86 := Uppercase(RemoveBackslashUnlessRoot(Trim(GetEnv('PROGRAMFILES(X86)'))));

  if (Norm = Prof) or (Norm = LocalApp) or (Norm = RoamApp) or (Norm = WinDir) or
     (Norm = ProgF) or (Norm = ProgF86) or (Norm = SysDrive + '\USERS') or
     (Norm = Prof + '\DESKTOP') or (Norm = Prof + '\DOCUMENTS') or (Norm = Prof + '\DOWNLOADS') then
    Exit;

  Result := False;
end;

procedure SafePurgeManagedVault(const VaultDir: String);
var
  CleanVault, MarkerPath: String;
begin
  CleanVault := RemoveBackslashUnlessRoot(Trim(VaultDir));
  if (CleanVault = '') or (not DirExists(CleanVault)) or IsUnsafePurgeDir(CleanVault) then
    Exit;

  { 5.4 Safety Gate: require explicit managed ownership marker before deleting any vault contents }
  MarkerPath := CleanVault + '\.pca_vault_marker';
  if not FileExists(MarkerPath) then
    Exit;

  { Delete ONLY known app-managed subfolders & files so unrelated files in shared directories survive untouched }
  if DirExists(CleanVault + '\frames') then
    DelTree(CleanVault + '\frames', True, True, True);
  if DirExists(CleanVault + '\camera') then
    DelTree(CleanVault + '\camera', True, True, True);

  DeleteFile(CleanVault + '\audit.db');
  DeleteFile(CleanVault + '\audit.db-wal');
  DeleteFile(CleanVault + '\audit.db-shm');
  DeleteFile(CleanVault + '\vault_pub.key');
  DeleteFile(CleanVault + '\vault_master.json');
  DeleteFile(CleanVault + '\vault_pin.json');
  DeleteFile(CleanVault + '\vault_pin_cache.bin');
  DeleteFile(CleanVault + '\service.log');
  DeleteFile(CleanVault + '\daemon.pid');
  DeleteFile(MarkerPath);

  { Remove parent VaultDir ONLY if now completely empty }
  RemoveDir(CleanVault);
end;

procedure SafePurgeMirrorLog(const MirrorLog: String);
var
  CleanMirror, MirrorDir: String;
begin
  CleanMirror := Trim(MirrorLog);
  if CleanMirror = '' then
    Exit;
  { Delete ONLY the exact audit_mirror.log file itself and remove its parent dir ONLY if empty }
  if FileExists(CleanMirror) and (CompareText(ExtractFileName(CleanMirror), 'audit_mirror.log') = 0) then
  begin
    DeleteFile(CleanMirror);
    MirrorDir := RemoveBackslashUnlessRoot(ExtractFileDir(CleanMirror));
    if (MirrorDir <> '') and (not IsUnsafePurgeDir(MirrorDir)) and DirExists(MirrorDir) then
      RemoveDir(MirrorDir);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  AppDir, ConfigPath, TaskName, ShortcutSuffix, PipeName: String;
  DesktopLnk, ProgramsLnk: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
    ConfigPath := AppDir + '\config.json';
    TaskName := Trim(GetPreviousData('TaskName', ''));
    if TaskName = '' then
      TaskName := Trim(ReadExistingConfigField(ConfigPath, 'task_name'));
    if TaskName = '' then
      TaskName := 'PCActivityAuditDaemon';

    { Capture VaultDir & MirrorLogPath BEFORE Inno deletes config.json and the Uninstall registry key }
    UninstallVaultDir := Trim(GetPreviousData('VaultDir', ''));
    if UninstallVaultDir = '' then
      UninstallVaultDir := Trim(ReadExistingConfigField(ConfigPath, 'data_dir'));
    UninstallMirrorLog := Trim(GetPreviousData('MirrorLogPath', ''));
    if UninstallMirrorLog = '' then
      UninstallMirrorLog := Trim(ReadExistingConfigField(ConfigPath, 'mirror_log_path'));

    PipeName := Trim(ReadExistingConfigField(ConfigPath, 'pipe_name'));
    StopProcessesInDir(AppDir, PipeName);
    DeleteScheduledTask(TaskName);

    ShortcutSuffix := GetPreviousData('ShortcutSuffix', '');
    DesktopLnk := ExpandConstant('{userdesktop}\PC Activity Audit') + ShortcutSuffix + '.lnk';
    ProgramsLnk := ExpandConstant('{userprograms}\PC Activity Audit') + ShortcutSuffix + '.lnk';
    if FileExists(DesktopLnk) then
      DeleteFile(DesktopLnk);
    if FileExists(ProgramsLnk) then
      DeleteFile(ProgramsLnk);
    if FileExists(ConfigPath) then
      DeleteFile(ConfigPath);
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
    if HasFlagParam('PURGEVAULT') then
    begin
      SafePurgeManagedVault(UninstallVaultDir);
      SafePurgeMirrorLog(UninstallMirrorLog);
    end;
    if DirExists(AppDir + '\_internal') then
      DelTree(AppDir + '\_internal', True, True, True);
    if DirExists(AppDir) then
      RemoveDir(AppDir);
  end;
end;
