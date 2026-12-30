# 安全风险警示、隐私红线与合法使用须知
# Safety Warning, Privacy Boundaries & Legal Notice

> [!CAUTION]
> **请务必在下载、编译、安装或运行 PC Activity Audit 之前完整阅读本须知。**
> 安装向导在写入任何文件前同样会强制展示《安全声明与知情同意》并要求明确勾选同意；不同意或关闭向导将中止安装且不写入任何文件。
>
> **Please read this notice carefully before downloading, building, installing, or running PC Activity Audit.**
> The installer enforces an explicit Security Warning & Informed Consent gate before writing any files to disk.

---

## 一、合法使用边界与责任声明（Legal & Ethical Use）

1. **仅限本人或已获明确书面授权的设备**
   - 本软件的设计初衷是协助个人计算机所有者（例如在宿舍、共享办公桌或离座期间）对**自己的 Windows 终端**进行本地安全审计与防篡改自查。
   - **严禁**将本软件安装于未经设备所有权人及合法使用人**事先明确知情同意**的任何计算机上，严禁用于非法监控、窃取商业机密、刺探他人隐私或任何违反所在国家/地区法律法规（包括但不限于《中华人民共和国个人信息保护法》《网络安全法》及 GDPR 等隐私法规）的行为。
2. **使用者独立承担法律责任**
   - 依据 GNU GPL v3.0 协议，本软件按“原样（AS IS）”提供，不附带任何明示或默示担保。开发者与贡献者对任何违规部署、未经授权监控或因不当使用导致的直接、间接、附带或后果性损失不承担任何法律责任。
3. **公共场所与多人共享场景提示**
   - 若开启「防盗摄像头抓拍」功能，请确认摄像头视角不涉及他人私密空间或无关人员隐私；在宿舍等公共居住环境下使用前，请自觉遵守宿舍管理与隐私保护规范。

---

## 二、数据采集范围与绝对隐私红线（What Is & Is NOT Collected）

### 本软件**会记录**的本地审计信息（仅存储在你指定的本机目录）
- **窗口与进程时间线**：前台活动窗口进程名、可执行文件路径、窗口标题、活跃与闲置时长、锁屏/解锁及休眠唤醒事件。
- **文件系统与外设事件**：个人目录（桌面、文档、下载）的文件新建/修改/删除/重命名、`Recent` 文件打开路径、资源管理器打开的文件夹路径、通过剪贴板复制的**文件路径列表**（`CF_HDROP`），以及 U 盘/移动硬盘/MTP 便携设备的接入与拔出记录。
- **差量屏幕画面**：工作站处于解锁且活跃状态时，在画面发生变化后按最低间隔采集压缩 JPEG 帧，并在内存中直接加密为 `.jenc`。
- **防盗镜头抓拍（可随时关闭）**：仅在满足用户自定义条件（如长时间无操作后恢复操作、长时锁屏解锁/休眠唤醒、外设接入、面板密码连续输错熔断或手动测试）且当前无其他软件占用摄像头时抓拍单帧，在内存中直接加密为 `.jenc`。

### 本软件**绝对不会做**的隐私红线（受自动化测试集 `tests/test_hooks_and_privacy.py` 强制约束）
1. **绝不记录键盘输入（Zero Keylogging）**：无任何 `WH_KEYBOARD` / `WH_KEYBOARD_LL` / `GetAsyncKeyState` 键盘钩子。
2. **绝不读取剪贴板文本或密码**：严禁访问 `CF_TEXT` / `CF_UNICODETEXT` / `CF_OEMTEXT`。
3. **绝不联网、零遥测、零监听端口**：无本地 HTTP 服务器、无浏览器网页界面、无 TCP/UDP 监听端口、无任何外发网络请求或遥测统计。
4. **绝不落盘明文图像**：在两级加密保险箱初始化前，屏幕与摄像头采集模块均拒绝将明文 `.jpg` 写入磁盘；初始化后全部图像均在内存通过 `X25519 + HKDF-SHA256 + AES-256-GCM` 加密后落盘。
5. **敏感窗口自动避让**：检测到 KeePass、1Password、Bitwarden、Enpass、浏览器无痕/InPrivate 窗口或网银标题关键词时自动跳过截屏（仅保留基础窗口时间线）。
6. **绝不伪装隐蔽运行**：支持清晰的计划任务登记、可见的系统托盘状态与“一键开启/停止后台记录”二值开关，并提供完整标准卸载程序。

---

## 三、重要安全风险与技术局限警示（Known Risks & Limitations）

1. **未签名安装包的安全提示（Windows SmartScreen 与杀软误报）**
   - 开源发布的 `PCActivityAudit-Setup.exe` **未使用商业代码签名证书签名**；同时由于程序合理调用了屏幕采集、Win32 窗口钩子、摄像头接口与计划任务 API，下载或安装时可能触发 Windows SmartScreen“未知发布者”弹窗或第三方安全软件启发式拦截。
   - **安全验证建议**：请务必比对 GitHub Release 随附的 `SHA256SUMS.txt` 校验和，或直接审阅源码后运行 `packaging/build_installer.py` 从源码自行构建安装包。
2. **长主密钥丢失不可恢复（Zero Recovery Backdoor）**
   - 本软件不设任何云端找回或开发商后门。底层 X25519 私钥仅由你的**长主密钥**（`PBKDF2-HMAC-SHA256` $600,000$ 轮 + `AES-256-GCM`）加密保护。一旦遗忘长主密钥，任何人都无法解密历史 `.jenc` 画面与照片，只能清空数据后重新初始化保险箱。
3. **本地管理员权限与物理接触边界**
   - 尽管加密目录与镜像日志已施加受保护 NTFS ACL（仅限当前用户、`SYSTEM` 与 `Administrators`），但拥有本机 Windows 管理员权限或物理拆盘权限的攻击者仍可能直接删除数据目录、终止进程或移除计划任务。不过，由于所有画面与照片均采用非对称公钥加密落盘，即使硬盘被直接拆走，没有你的长主密钥也无法解密任何历史图像。
4. **摄像头硬件提示灯不可屏蔽**
   - 笔记本电脑摄像头旁的白色 LED 指示灯由硬件电路直接控制，抓拍瞬间会亮起约 $0.6 \sim 1\text{ s}$ 后自动熄灭。本软件不会也不可能绕过硬件提示灯。
5. **Windows 锁屏输错密码日志（Event 4625）权限说明**
   - Windows 默认限制标准用户读取系统 `Security` 安全日志。若需审计锁屏输错密码，须由机主自行以管理员身份授权 `Event Log Readers` 只读组权限（详见 `README.md`），本软件不会静默提权。

---

## English Summary

- **Authorized Devices Only**: PC Activity Audit is strictly intended for personal, locally owned Windows PCs or devices with explicit prior written consent of the owner and users. Unauthorized surveillance or covert monitoring of others is strictly prohibited, and users bear sole legal responsibility for compliance with applicable laws.
- **Zero Keylogging & Local-Only Guarantee**: The application NEVER logs keystrokes, NEVER reads clipboard text/passwords (`CF_HDROP` file paths only), opens ZERO network ports, sends ZERO telemetry, and encrypts all screen/camera frames strictly in RAM (`X25519 + AES-256-GCM`) before writing `.jenc` files to disk.
- **Unsigned Binary Warning**: Prebuilt GitHub Release installers (`PCActivityAudit-Setup.exe`) are unsigned and may trigger Windows SmartScreen or heuristic antivirus alerts. Always verify `SHA256SUMS.txt` or build directly from auditable source code via `packaging/build_installer.py`.
- **No Recovery Backdoor**: If you lose your Tier-1 Master Key, encrypted `.jenc` history cannot be recovered by anyone. Back up your Master Key offline in a safe place.
