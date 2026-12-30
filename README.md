# PC Activity Audit

**简体中文** | [English](README.en.md)

PC Activity Audit 是一款运行于 Windows 10 与 Windows 11 的本地活动审计与加密自查工具。程序拆分为低优先级无窗口后台采集器 `PCActivityAuditCollector.exe` 与原生桌面控制台 `PCActivityAudit.exe` 两部分，面向个人电脑离座、宿舍或共享桌面等本地自查场景，用于记录设备解锁时间、窗口活跃轨迹、文件变更、外接存储接入以及经加密保存的屏幕差量画面与摄像头抓拍图像。

> [!CAUTION]
> 使用本软件前请阅读以下风险提示与合法使用边界，完整条款见 [SAFETY_AND_LEGAL_NOTICE.md](SAFETY_AND_LEGAL_NOTICE.md) 与 [SECURITY.md](SECURITY.md)。
>
> 1. 本软件仅限安装于本人合法拥有，或已取得设备所有者及使用人事先明确书面同意的 Windows 计算机。禁止将本软件用于未经授权的监控或获取他人隐私，由此产生的法律责任由使用者自行承担。
> 2. 本软件不具备隐蔽运行伪装机制。安装程序在写入文件前会强制展示安全声明与知情同意页面，运行时提供系统托盘图标以及明确的后台记录启停开关，并支持通过系统应用列表完整卸载。
> 3. GitHub Releases 发布的安装包与升级包均未使用商业代码签名证书，下载或运行时可能触发 Windows SmartScreen 未知发布者提示或安全软件启发式拦截。请核对随附的 `SHA256SUMS.txt` 校验和，或直接从源码自行构建。

---

## 隐私与安全边界

项目内置静态与行为测试集 [tests/test_hooks_and_privacy.py](tests/test_hooks_and_privacy.py)，持续验证以下约束：

1. **不记录键盘按键内容**：产品代码不包含 `WH_KEYBOARD`、`WH_KEYBOARD_LL`、`GetAsyncKeyState` 或同类键盘钩子，仅通过 `GetLastInputInfo` 读取系统空闲时长。
2. **后台采集不读取剪贴板文本**：后台剪贴板审计仅读取 `CF_HDROP` 格式的文件路径列表，不读取 `CF_TEXT`、`CF_UNICODETEXT` 或 `CF_OEMTEXT`。桌面控制台仅在用户主动点击复制恢复主密钥或在密码框粘贴时调用系统剪贴板，并在复制主密钥 $60\text{ s}$ 后自动清空剪贴板中的相同内容。
3. **完全离线运行**：程序不包含本地 HTTP 服务器、网页模板或外部网络请求代码，不监听任何 TCP/UDP 端口，也不发送遥测数据。后台采集器与桌面控制台仅通过受当前用户 SID 与 `SYSTEM` DACL 限制的本地 Windows 命名管道通信。
4. **图像数据全程内存加密落盘**：后台采集器仅持有 $32$ 字节 `X25519` 公钥 `vault_pub.key`。屏幕差量帧与摄像头抓拍图像均在内存中经 `X25519 + HKDF-SHA256 + AES-256-GCM` 加密为 `.jenc` 文件后原子写入磁盘；在保管库未初始化前，采集器拒绝写入任何明文 `.jpg` 文件。
5. **跨显示器隐私窗口避让**：截屏前会枚举全部显示器上当前可见、未最小化且未被虚拟桌面隐藏的顶层窗口。检测到 KeePass、1Password、Bitwarden、Enpass 或网银相关窗口时始终强制跳过截屏；针对浏览器无痕或 InPrivate 窗口的自动跳过默认开启，也可在设置中按需关闭。

---

## 系统架构

```mermaid
flowchart LR
    subgraph Collector["后台采集器 PCActivityAuditCollector.exe"]
        C1["前台窗口、锁屏与休眠唤醒监听"]
        C2["资源管理器目录、Recent 记录与 CF_HDROP"]
        C3["USB 存储、MTP 便携设备与实时文件变更"]
        C4["跨屏隐私检测、差量截屏与 Media Foundation 抓拍"]
        C5["内存公钥加密 X25519 + AES-256-GCM"]
        C1 & C2 & C3 & C4 --> C5
    end

    subgraph Vault["本地加密保管库 NTFS ACL"]
        V1["audit.db (SQLite WAL)"]
        V2["frames/YYYY-MM-DD/HH/*.jenc"]
        V3["camera/YYYY-MM-DD/*.jenc"]
        V4["vault_pub.key + vault_master.json + PV2 DPAPI"]
    end

    subgraph GUI["桌面控制台 PCActivityAudit.exe (PySide6)"]
        G1["双层验证门禁"]
        G2["时间轴回放、安全异常、摄像头抓拍与屏幕统计"]
        G3["Ctrl+K 全局检索、存储轮替设置与系统托盘"]
    end

    C5 -- "写入密文与审计事件" --> Vault
    GUI <-- "本地命名管道 IPC" --> Collector
    Vault -- "只读连接与内存解密渲染" --> GUI
```

---

## 功能说明

### 后台事件与窗口审计
- 跟踪前台活动窗口进程、路径与标题，区分锁屏解锁、休眠唤醒与短时安全桌面切换，并按单调递增时间戳归档窗口活跃时长。
- 通过 `SetWinEventHook`、Windows `Recent` 目录、`watchdog` 与 `CF_HDROP` 记录文件夹访问、文件打开、个人目录及新接入 U 盘的文件变更和剪贴板文件复制路径。
- 通过 Windows `cfgmgr32` 接口检测 U 盘、移动硬盘及无盘符 MTP 便携设备的接入与移除，并原生同步 Windows `System` 与 `Security` 事件日志，采用正向连续游标机制避免积压日志跳号漏读。
- 通过独立隐藏消息窗口监听 `WM_POWERBROADCAST` 电源广播，兼容 Windows 11 现代待机（S0ix）与传统休眠唤醒事件。

### 屏幕差量记录与摄像头抓拍
- 仅在工作站解锁且处于活跃状态、并且画面较上一帧存在变化时采集差量帧，静止画面自动执行退避采样以降低 CPU 与磁盘开销。
- 通过 Windows 原生 Media Foundation 接口调用彩色摄像头，不依赖 OpenCV，自动过滤 Windows Hello 红外设备；抓拍前检查 Windows `ConsentStore` 占用状态，视频通话或会议期间自动跳过。
- 抓拍参数支持在桌面端实时修改并热生效，包括无操作静置恢复阈值 $0.5\text{–}240$ 分钟、防连拍冷却间隔 $10\text{–}3600$ 秒、锁屏触发最小时长 $0\text{–}3600$ 秒，以及各触发条件的独立开关。

### 双层加密保管库与数据清理
- **恢复主密钥**：长度不少于 $12$ 位，经 $600,000$ 轮 `PBKDF2-HMAC-SHA256` 与 `AES-256-GCM` 保护底层 `X25519` 私钥。连续输错 $5$ 次触发持久化至数据库的 $60\text{ s}$ 冷却锁定，重启后仍生效。
- **日常 4 位快捷 PIN**：借助当前用户 Windows DPAPI 封装为 `PV2` 格式，失败计数密封于密文内部以防止篡改清零。控制台连续无操作 $15$ 分钟自动锁定，快捷密码连续输错 $5$ 次将立即销毁缓存并触发抓拍。
- **深度锁定与全量清空**：可随时手动销毁快捷 PIN 缓存进入深度锁定；验证恢复主密钥后可执行全量数据清理，逐一校验磁盘密文删除结果、执行数据库 `VACUUM` 压缩并同步清空镜像日志，同时保留原有加密密钥。

### 自定义存储轮替与容量保护
- 支持在桌面控制台「安全与设置」中自定义记录保留天数与容量上限并即时生效，无需重启后台服务：
  - 保留天数支持 $1\text{–}365$ 天，默认 $7$ 天，提供 $3 / 7 / 14 / 30 / 90$ 天快捷档位。
  - 容量上限支持 $1\text{–}500\text{ GiB}$，默认 $20\text{ GiB}$，提供 $5 / 10 / 20 / 50 / 100\text{ GiB}$ 快捷档位，统一按二进制 $\text{GiB}$ 核算，即 $1\text{ GiB} = 1024^3\text{ bytes}$。
- 后台每 $5$ 分钟执行一次轮替维护，首先清理超过保留天数的整日目录及临界日期内的过期单文件，当总占用达到上限 $95\%$ 时按最旧小时桶滚动清理至 $88\%$ 以下。
- 若清理全部可删历史桶后目录体积仍超过设定上限，或所在磁盘剩余可用空间低于 $2\text{ GiB}$，采集器将自动暂停新增截屏与摄像头图像写入并在控制台顶部展示提示横幅，同时保留文本类安全事件记录。

### 原生桌面控制台
- 基于 `PySide6` 构建，提供浅色与深色两套主题，包含时间轴回放、安全异常、摄像头抓拍、屏幕使用统计四个视图及 `Ctrl+K` 全局检索。
- 事件流与安全异常列表采用 `QListView` 搭配自定义模型与绘制代理实现，时间轴回放支持数据库游标分页加载，时间轴缩略条采用静态图层缓存以减少拖拽重绘开销。
- 控制台提供后台记录启停开关与开机自动静默启动开关；当用户主动关闭后台记录后，采集器在启动阶段会校验持久化配置，防止计划任务或重启将其重新拉起。

---

## 安装与升级指南

### 首次安装：使用完整安装包

1. 在本仓库 Releases 页面下载对应版本的 `PCActivityAudit-Setup-v3.0.0.exe` 与 `SHA256SUMS.txt`。
2. 在 PowerShell 中校验文件哈希，确认与 `SHA256SUMS.txt` 完全一致：
   ```powershell
   Get-FileHash .\PCActivityAudit-Setup-v3.0.0.exe -Algorithm SHA256
   ```
3. 运行 `PCActivityAudit-Setup-v3.0.0.exe`，阅读并勾选知情同意页面后选择安装目录与加密保管库目录完成安装。默认安装目录为 `%LOCALAPPDATA%\PCActivityAudit`，默认数据目录为 `{app}\Vault`。
4. 首次打开主程序后，按向导设置恢复主密钥与 4 位快捷 PIN。恢复主密钥无云端找回或开发商后门，请务必离线妥善保存。

### 已有 v2.0.0 用户升级：使用轻量升级包

如果你已在本机安装 `v2.0.0`，无需重复下载完整 Qt 与 Python 运行时，可直接下载约 $10\text{ MB}$ 的 **`PCActivityAudit-Upgrade-v3.0.0.exe`** 进行无损原地升级：

1. 校验 `PCActivityAudit-Upgrade-v3.0.0.exe` 的 `SHA-256` 哈希值。
2. 双击运行升级包，向导会自动识别既有安装目录、校验基础运行时兼容性，在升级前为旧版程序文件、`config.json` 与 `audit.db` 创建只读 `SHA-256` 备份。
3. 升级过程会完整保留你的历史加密画面、摄像头抓拍记录与双层密钥配置；若升级后健康校验失败，升级器会自动回滚至备份版本。
4. 完整安装包 `PCActivityAudit-Setup-v3.0.0.exe` 同样支持覆盖升级；若系统缺少旧版运行时文件，请直接运行完整安装包。

---

## 从源码运行与洁净构建

运行环境要求为 Windows 10/11 x64 与 Python 3.12 及以上版本：

```powershell
# 1. 创建并配置隔离虚拟环境
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# 2. 运行全部自动化测试，所有测试均运行于临时隔离目录
.\.venv\Scripts\python.exe -m pytest -v tests/

# 3. 源码模式启动后台采集器与桌面控制台
.\.venv\Scripts\python.exe collector.py
.\.venv\Scripts\python.exe gui_app.py
```

如需自行打包 `PCActivityAudit-Setup-v3.0.0.exe` 与 `PCActivityAudit-Upgrade-v3.0.0.exe`，需先安装 [Inno Setup 6](https://jrsoftware.org/isinfo.php)，并建议使用不含个人用户名的中性构建目录以避免本机路径编入字节码：

```powershell
# 1. 洁净构建完整安装包、轻量升级包与统一 SHA256SUMS.txt
D:\_pca_build\venv\Scripts\python.exe packaging\build_installer.py --build-root D:\_pca_build

# 2. 执行源码树与构建产物的零个人信息泄露扫描
D:\_pca_build\venv\Scripts\python.exe scripts\verify_zero_pii.py `
  --stage D:\_pca_build\src --dist dist --inno-stage D:\_pca_build\inno_stage `
  --installer dist\PCActivityAudit-Setup-v3.0.0.exe `
  --upgrader dist\PCActivityAudit-Upgrade-v3.0.0.exe --check-repo .

# 3. 执行无系统 Python 隔离沙箱全生命周期验证
D:\_pca_build\venv\Scripts\python.exe scripts\verify_sandbox.py `
  --installer dist\PCActivityAudit-Setup-v3.0.0.exe `
  --upgrader dist\PCActivityAudit-Upgrade-v3.0.0.exe
```

---

## 可选配置：开启 Windows 锁屏输错密码审计

Windows 默认禁止标准用户读取 `Security` 安全日志。若需记录他人多次试错锁屏密码的 Event `4625` 事件，可由设备所有者以管理员身份运行命令提示符执行以下三条命令，随后注销或重启生效。程序本身不会自动申请或执行提权操作：

```cmd
powershell -Command "Add-LocalGroupMember -SID S-1-5-32-573 -Member $env:USERNAME"
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /set /subcategory:"{0CCE921C-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
```

---

## 卸载与数据保留

可通过 Windows「设置 → 应用 → 已安装的应用」卸载 **PC Activity Audit**，或直接运行安装目录内的 `unins000.exe`。卸载程序会停止运行中的控制台与采集器进程，清除程序文件、计划任务与快捷方式，并默认保留加密保管库目录以防误删历史数据。

若确认要连同保管库一并移除，可在命令行附带 `/PURGEVAULT` 参数执行卸载。为避免误删共用目录中的无关文件，`/PURGEVAULT` 仅会在检测到受管目录标记文件 `.pca_vault_marker` 且路径非根目录或用户主目录时，清理本软件受管的数据子目录与文件。

---

## 常见问题

1. **忘记 4 位快捷 PIN 应如何处理？**
   在解锁界面切换至恢复主密钥模式，输入恢复主密钥即可解锁并重新设定新的 4 位快捷 PIN。
2. **忘记恢复主密钥是否能够找回历史数据？**
   无法找回。程序无云端账号与恢复后门，底层私钥仅由恢复主密钥加密保护。忘记主密钥后只能清空保管库目录并重新初始化。
3. **路径与配置按何种顺序加载？**
   按优先级依次读取环境变量 `PC_AUDIT_DATA_DIR` 等覆写项、安装目录 `{app}\config.json`、`%LOCALAPPDATA%\PCActivityAudit\config.json`，若均未配置则使用 `%LOCALAPPDATA%\PCActivityAudit\Vault` 以及通过 Windows Known Folders 动态获取的个人目录。
4. **使用摄像头抓拍时会屏蔽硬件指示灯吗？**
   不会。摄像头旁的指示灯由硬件电路直接控制，每次抓拍亮灯时间约为 $0.6\text{–}1\text{ s}$ 后自动释放。

---

## 审查记录与开源协议

- 第三方综合审查逐项复核、修复说明与 Windows 实测数据见：[docs/REVIEW_RESPONSE_v3.md](docs/REVIEW_RESPONSE_v3.md)
- 早期架构审查与基准报告见：[REVIEW_REPORT.md](REVIEW_REPORT.md)
- 版本更新历史见：[CHANGELOG.md](CHANGELOG.md)
- 本项目采用 **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)** 协议开源；随安装包分发的第三方组件及遵循 LGPL-3.0 的 `PySide6-Essentials / Qt 6` 动态库合规说明见：[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。
