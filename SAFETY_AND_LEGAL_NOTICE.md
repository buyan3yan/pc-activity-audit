# 安全风险警示、隐私红线与合法使用须知
# Safety Warning, Privacy Boundaries & Legal Notice

> [!CAUTION]
> 请在下载、编译、安装或运行 PC Activity Audit 之前完整阅读本须知。安装向导在写入任何文件前同样会强制展示安全声明与知情同意页面，未勾选同意或关闭向导将中止安装且不写入任何文件。
>
> Please read this notice carefully before downloading, building, installing, or running PC Activity Audit. The installer enforces an explicit Security Warning and Informed Consent gate before writing any files to disk.

---

## 一、合法使用边界与责任声明 / Legal & Ethical Use

1. **仅限本人或已获明确书面授权的设备**
   - 本软件面向个人计算机所有者在离座、宿舍或共享桌面等场景下的本地安全审计与防篡改自查。
   - 严禁将本软件安装于未经设备所有权人及合法使用人事先明确知情同意的任何计算机上，严禁用于非法监控、窃取商业机密、刺探他人隐私或任何违反所在国家及地区法律法规的行为。
2. **使用者独立承担法律责任**
   - 依据 GNU GPL v3.0 协议，本软件按原样提供，不附带任何明示或默示担保。开发者与贡献者对任何违规部署、未经授权监控或因不当使用导致的直接、间接、附带或后果性损失不承担任何法律责任。
3. **公共居住与共享空间提示**
   - 开启摄像头抓拍功能前，请确认镜头视角不涉及他人私密空间或无关人员隐私，并遵守宿舍、实验室或办公场所的管理规范。

---

## 二、数据采集范围与隐私红线 / What Is & Is NOT Collected

### 本软件记录的本地审计信息
- **窗口与进程时间线**：前台活动窗口进程名、可执行文件路径、窗口标题、活跃与闲置时长、锁屏解锁与休眠唤醒事件。
- **文件系统与外设事件**：个人目录的文件新建、修改、删除与重命名，`Recent` 文件打开路径，资源管理器打开的文件夹路径，通过剪贴板复制的文件路径列表 `CF_HDROP`，以及 USB 存储与 MTP 便携设备的接入与拔出记录。
- **差量屏幕画面**：工作站处于解锁且活跃状态、并且画面发生变化时采集的 JPEG 帧，全程在内存中加密为 `.jenc` 后落盘。
- **摄像头抓拍图像**：仅在满足用户所启用的触发条件且当前无其他应用占用摄像头时采集单帧，同样在内存中直接加密为 `.jenc`，可随时在设置中停用。

### 本软件严格禁止的行为
1. **不记录键盘输入**：不含任何 `WH_KEYBOARD`、`WH_KEYBOARD_LL`、`GetAsyncKeyState` 键盘钩子。
2. **后台采集不读取剪贴板文本或密码**：后台剪贴板监听仅访问 `CF_HDROP` 文件路径列表，不读取 `CF_TEXT`、`CF_UNICODETEXT` 或 `CF_OEMTEXT`。桌面控制台仅在用户主动粘贴或点击复制恢复主密钥时调用剪贴板，且复制主密钥 $60\text{ s}$ 后自动清空剪贴板中的相同文本。
3. **不联网、无遥测、无监听端口**：无本地 HTTP 服务器、无浏览器网页界面、无 TCP/UDP 监听端口、无任何外发网络请求。
4. **不落盘明文图像**：保管库未初始化前拒绝向磁盘写入明文 `.jpg`；初始化后全部图像均经 `X25519 + HKDF-SHA256 + AES-256-GCM` 内存加密后写入。
5. **跨显示器敏感窗口避让**：枚举所有显示器上当前可见、未最小化且未被隐藏的顶层窗口，密码管理器与网银窗口始终强制跳过截屏；浏览器无痕或 InPrivate 窗口默认自动跳过，用户也可在设置中自行开关。
6. **不伪装隐蔽运行**：支持用户主动关闭后台记录且启动入口严格校验停录状态，不被计划任务擅自拉起；运行时提供托盘状态提示与完整标准卸载程序。

---

## 三、重要安全风险与技术局限 / Known Risks & Limitations

1. **未签名安装包提示**
   - GitHub Releases 发布的 `PCActivityAudit-Setup-v3.0.0.exe` 与 `PCActivityAudit-Upgrade-v3.0.0.exe` 未使用商业代码签名证书签名，可能触发 Windows SmartScreen 未知发布者提示或第三方安全软件启发式拦截。建议先核对 `SHA256SUMS.txt` 校验和，或直接从源码自行构建。
2. **恢复主密钥丢失不可恢复**
   - 本软件无云端账号与开发商后门。一旦遗忘恢复主密钥，任何人都无法解密历史 `.jenc` 数据，只能清空保管库后重新初始化。
3. **本地管理员与物理访问边界**
   - 尽管数据目录与镜像日志施加了受保护 NTFS ACL，但持有本机 Windows 管理员权限或物理拆盘权限的人员仍可终止进程或删除数据目录。由于图像均采用非对称公钥加密落盘，即使硬盘被离线读取，没有恢复主密钥也无法解密历史画面。
4. **摄像头硬件指示灯不可屏蔽**
   - 摄像头旁的 LED 指示灯由硬件电路直接控制，每次抓拍亮起约 $0.6\text{–}1\text{ s}$ 后熄灭，软件不会也不可能绕过硬件提示灯。
5. **Windows Event 4625 权限边界**
   - 读取系统 `Security` 安全日志以记录锁屏输错密码需要设备所有者主动在管理员命令行授权 `Event Log Readers` 组与审核策略，软件本身不执行自动提权。

---

## English Summary

- **Authorized Devices Only**: PC Activity Audit is strictly for Windows PCs owned by you or audited with explicit prior written informed consent. Users bear sole legal responsibility for lawful deployment.
- **Privacy Invariants**: Zero keylogging, zero background clipboard text reading (`CF_HDROP` file paths only), zero network ports or telemetry, zero plaintext image files on disk (`X25519 + AES-256-GCM` in RAM), multi-monitor privacy window skipping, and strict enforcement of user stop-recording state.
- **Unsigned Binaries**: Release installers (`PCActivityAudit-Setup-v3.0.0.exe`) and upgraders (`PCActivityAudit-Upgrade-v3.0.0.exe`) are unsigned and may trigger SmartScreen or heuristic alerts. Verify `SHA256SUMS.txt` or build directly from source.
- **No Recovery Backdoor**: Lost Recovery Master Keys cannot be recovered by anyone. Keep an offline backup.
