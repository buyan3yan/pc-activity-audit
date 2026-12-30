# PC Activity Audit · 本地 Windows 电脑安全审计终端

**简体中文** | [English](README.en.md)

> **100% 纯本地运行 · 纯原生 Windows 桌面应用（PySide6） · 零监听端口与零遥测 · 非对称两级加密保险箱 · 7 天 / 20 GB 自动轮替 · GNU GPL v3.0 开源**

**PC Activity Audit** 是一款面向个人 Windows 计算机的本地安全审计与防篡改自查工具。它采用「低优先级无窗口后台采集器（`PCActivityAuditCollector.exe`） + 纯原生桌面控制台（`PCActivityAudit.exe`）」双端架构，帮助设备所有者在离座、宿舍或共享桌面场景下，以极低资源开销透明掌握电脑是否被他人动过、何时被解锁、打开或复制了哪些文件以及接入了什么外设。

> [!CAUTION]
> **重要安全风险警示与合法使用须知（请在使用前必读）**
> 1. **仅限合法授权设备**：本软件**仅限安装并运行于本人合法拥有或已取得明确书面知情同意的 Windows 设备**。严禁用于未经授权监控、窃取或刺探他人隐私，一切违规使用后果由使用者自行承担。
> 2. **绝非隐蔽间谍软件**：本软件严格遵守**零键盘记录、零剪贴板文本/密码读取、零联网回传、零明文图像落盘**五大红线；安装前强制弹出《安全声明与知情同意》确认页，运行时提供清晰的系统托盘状态与“一键开启/停止”开关。
> 3. **未签名安装包提示**：GitHub Releases 发布的 `PCActivityAudit-Setup.exe` 未使用商业代码签名证书，下载或运行时可能触发 Windows SmartScreen 未知发布者提示或杀软启发式告警。请务必核对随附 `SHA256SUMS.txt` 或直接从源码自行构建。
> 4. 完整法律声明、隐私边界与安全局限请务必阅读：**[《安全风险警示、隐私红线与合法使用须知》](SAFETY_AND_LEGAL_NOTICE.md)** 与 **[《安全策略（SECURITY.md）》](SECURITY.md)**。

---

## 核心隐私红线（由自动化测试强制验证）

仓库内置 [tests/test_hooks_and_privacy.py](tests/test_hooks_and_privacy.py) 静态与行为门禁，对全部产品源码持续执行以下硬约束：

1. **绝不记录键盘输入**：不含任何 `WH_KEYBOARD` / `WH_KEYBOARD_LL` / `GetAsyncKeyState` 键盘钩子。
2. **绝不读取剪贴板文本或密码**：剪贴板审计仅读取 `CF_HDROP`（复制的文件路径列表），绝不读取 `CF_TEXT`、`CF_UNICODETEXT`、`CF_OEMTEXT`。
3. **100% 纯本地离线运行**：无本地 HTTP 服务、无浏览器模板、无监听 TCP/UDP 端口、无任何外发网络请求或遥测；双端仅通过受当前用户 SID 与 `SYSTEM` DACL 保护的本地 Windows 命名管道通信。
4. **零明文图像落盘**：后台采集器仅持有 $32$ 字节 X25519 公钥（`vault_pub.key`），屏幕差量帧与防盗镜头照片全部在内存中经 `X25519 + HKDF-SHA256 + AES-256-GCM` 加密为 `.jenc` 后原子写入磁盘；保险箱未初始化前拒绝向磁盘写入明文 `.jpg`。
5. **敏感窗口自动跳过截屏**：自动识别 KeePass、1Password、Bitwarden、Enpass、无痕/InPrivate 浏览器及网银标题关键词并跳过截屏。

---

## 系统架构

```mermaid
flowchart LR
    subgraph Collector["后台采集器 (PCActivityAuditCollector.exe · BelowNormal)"]
        C1["窗口/锁屏/休眠/进程审计"]
        C2["SetWinEventHook 文件夹 + Recent 文件 + CF_HDROP"]
        C3["USB 磁盘 / MTP 手机外设 + 动态写入监控"]
        C4["双屏差量截屏 + 原生 Media Foundation 镜头抓拍"]
        C5["内存公钥加密 (X25519 + AES-256-GCM)"]
        C1 & C2 & C3 & C4 --> C5
    end

    subgraph Vault["受保护本地加密仓 (Protected NTFS ACL · 7天 / 20GB)"]
        V1["audit.db (SQLite WAL · user_version=2)"]
        V2["frames/YYYY-MM-DD/HH/*.jenc"]
        V3["camera/YYYY-MM-DD/*.jenc"]
        V4["vault_pub.key + vault_master.json + PV2 DPAPI PIN"]
    end

    subgraph GUI["原生桌面控制台 (PCActivityAudit.exe · PySide6)"]
        G1["两级密码门禁 (长主密钥 / 4位快捷PIN)"]
        G2["时间轴回放 · 安全异常 · 访客抓拍 · 屏幕统计"]
        G3["Ctrl+K 全局检索 · 二值启停与开机自启 · 系统托盘"]
    end

    C5 -- "仅写入密文与事件" --> Vault
    GUI <-- "本地命名管道 IPC (用户 SID DACL)" --> Collector
    Vault -- "?mode=ro 只读 + 内存解密 QPixmap" --> GUI
```

---

## 主要功能一览

- **全维度操作留痕（无键盘记录）**：
  - 1 秒级前台窗口与活跃时长统计、锁屏/解锁/短时 UAC 区分、睡眠唤醒检测、异常进程启动审计、Windows 系统与安全事件日志原生同步。
  - 毫秒级文件资源管理器文件夹访问追踪（`SetWinEventHook` + COM）、Windows `Recent` 只读文件打开追踪、个人目录与新接入 U 盘的实时文件新建/修改/删除/移动监控，以及剪贴板文件复制路径（`CF_HDROP`）记录。
  - 支持 USB 存储设备及无盘符 MTP 手机（iPhone / Android）即插即报。
- **双屏差量加密录屏与防盗镜头抓拍**：
  - 仅在画面变化或关键事件触发时采集差量帧，空闲与锁屏期间自动休眠低耗（后台常驻内存约 $50\text{ MB}$）。
  - 基于 Windows 原生 Media Foundation 驱动直连彩色摄像头（免装 OpenCV、自动避开 Windows Hello 红外镜头、视频通话占用自动礼让、亮灯 $< 1\text{ s}$ 即释放）。
  - **全部抓拍时长与触发项可自由定制并实时热生效**：无操作静置触发时长（$0.5 \sim 240$ 分钟任意输入）、防连拍冷却间隔（$10 \sim 3600$ 秒）、锁屏触发最小时长（$0 \sim 3600$ 秒），以及四项独立触发开关（长静置恢复操作、锁屏解锁/休眠唤醒、插入 U 盘/手机、面板密码 5 次熔断）。
- **两级加密保险箱与紧急销毁**：
  - **一级长主密钥（$\ge 12$ 位）**：`PBKDF2-HMAC-SHA256`（$600,000$ 轮）+ `AES-256-GCM` 保护 X25519 私钥，支持一键生成 $24$ 位强随机密钥；连续输错 $5$ 次触发跨重启持久化 $60\text{ s}$ 冷却锁定。
  - **二级 4 位快捷 PIN（`PV2` + Windows DPAPI）**：日常快捷解锁（$15$ 分钟无操作自动重锁）；失败计数密封于 DPAPI 密文块内防止篡改清零，连错 $5$ 次立即销毁快捷缓存并触发抓拍。
  - **深度锁定与一键彻底销毁**：支持随时销毁快捷 PIN 缓存进入深度锁定；验证底层长主密钥后可一键物理清空全部 `.jenc` 画面/照片、执行 `VACUUM` 擦除数据库并清空镜像日志。
- **Apple macOS 极简原生桌面体验**：
  - 默认浅色模式 + 一键深色模式切换，提供**时间轴回放**（帧密度直方图、异常点跳转、$1\times \sim 10\times$ 播放）、**安全异常**、**访客抓拍**（点击可一键跳转拍下照片那一秒的屏幕回放）、**屏幕使用统计**（24 小时活跃柱状图 + Top 15 应用排行）及 `Ctrl+K` 全局检索。
  - 简洁二值运行控制：**「后台记录：已开启 / 已停止」** 与 **「开机自动静默启动」** 一键可控，配合清晰的系统托盘菜单。

---

## 快速安装与使用指南

### 方式一：下载预编译独立安装包（推荐，无需预装 Python）

1. 前往本仓库右侧 **Releases** 页面，下载最新 `v2.0.0` 中的 **`PCActivityAudit-Setup.exe`** 与 **`SHA256SUMS.txt`**。
2. **验证安装包完整性（强烈建议）**：在 PowerShell 中执行以下命令，确认输出哈希与 `SHA256SUMS.txt` 完全一致：
   ```powershell
   Get-FileHash .\PCActivityAudit-Setup.exe -Algorithm SHA256
   ```
3. 双击运行 `PCActivityAudit-Setup.exe`：
   - **关于 SmartScreen 提示**：因开源发布包未购买商业代码签名证书，Windows 可能弹出“Windows 已保护你的电脑”。确认 `SHA-256` 校验无误后点击「更多信息 → 仍要运行」；如对未签名二进制存有顾虑，推荐采用下方「方式二：从源码自行构建」。
   - **知情同意门禁**：向导会强制展示《安全声明与知情同意》页，须完整阅读并勾选同意后方可继续；点击取消或关闭窗口不会写入任何文件。
   - **路径与自启选项**：可自定义程序安装目录（默认 `%LOCALAPPDATA%\PCActivityAudit`）、加密保险箱数据目录（默认 `{app}\Vault`），以及是否勾选「开机自动静默启动后台记录」。
4. **首次启动初始化保险箱**：
   - 安装完成后从开始菜单或桌面打开 **PC Activity Audit**，按引导设置你的**底层长主密钥（$\ge 12$ 位，务必离线抄存备份，遗失无法找回）**与**日常 4 位快捷 PIN**。
   - 初始化完成后，后台采集器即自动加载公钥开始零明文加密记录。

### 方式二：从源码运行与自行构建安装包（Windows 10/11 x64，Python 3.12+）

```powershell
# 1. 创建并激活隔离虚拟环境
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# 2. 运行全量 41 项自动化测试（隔离临时目录，不触碰真实数据）
.\.venv\Scripts\python.exe -m pytest -v tests/

# 3. 直接以源码模式分别启动采集器与桌面控制台（调试用）
.\.venv\Scripts\python.exe collector.py
.\.venv\Scripts\python.exe gui_app.py
```

#### 洁净环境重新打包独立 `PCActivityAudit-Setup.exe`
打包需本机安装 [Inno Setup 6](https://jrsoftware.org/isinfo.php)，建议使用中性路径的干净虚拟环境（如 `D:\_pca_build\venv`）以防止本机用户路径编入 `.pyc` 字节码：

```powershell
# 1. 洁净构建安装包（自动打包 LICENSE / THIRD_PARTY_LICENSES.md / SAFETY_AND_LEGAL_NOTICE.md 并生成 SHA256SUMS.txt）
D:\_pca_build\venv\Scripts\python.exe packaging\build_installer.py --build-root D:\_pca_build

# 2. 源码树 + 打包产物双重 Zero-PII 零隐私泄露扫描
D:\_pca_build\venv\Scripts\python.exe scripts\verify_zero_pii.py `
  --stage D:\_pca_build\src --dist dist --inno-stage D:\_pca_build\inno_stage `
  --installer dist\PCActivityAudit-Setup.exe --check-repo .

# 3. 无系统 Python 隔离沙箱全生命周期验证（拒签中止 -> 安装运行 -> 干净卸载）
D:\_pca_build\venv\Scripts\python.exe scripts\verify_sandbox.py --installer dist\PCActivityAudit-Setup.exe
```

---

## 可选进阶配置：开启锁屏输错密码审计（Event 4625）

Windows 默认禁止标准用户读取系统 `Security` 安全日志。若需要捕捉他人试错锁屏密码的记录（Event `4625`），可由机主自行在**管理员命令提示符**中执行一次以下命令并注销/重启生效（本软件绝不自动静默提权）：

```cmd
powershell -Command "Add-LocalGroupMember -SID S-1-5-32-573 -Member $env:USERNAME"
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /set /subcategory:"{0CCE921C-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
```

---

## 卸载与数据清理

- 通过 Windows **设置 → 应用 → 已安装的应用** 找到 **PC Activity Audit** 卸载，或运行安装目录下的 `unins000.exe`。
- 卸载程序会自动停止运行中的控制台与采集器进程，清除计划任务、开始菜单与桌面快捷方式及全部二进制文件。
- **默认保留**你的加密保管库数据目录以防误删历史证据；若确认要连同加密数据仓一并彻底删除，可在命令行附加 `/PURGEVAULT` 参数执行卸载，或在卸载前先在软件「安全与设置」中用长主密钥执行「一键彻底清空全部数据」。

---

## 常见问题（FAQ）

1. **忘记 4 位快捷 PIN 怎么办？**
   在解锁页点击「改用长主密钥解锁」，输入你的底层长主密钥即可直接进入并重设新的 4 位快捷 PIN。
2. **忘记底层长主密钥怎么办？**
   本软件无云端、无开发商后门，任何人都无法恢复忘记主密钥的历史 `.jenc` 数据；你只能手动清空保险箱目录后重新初始化。因此初始化时请务必将长主密钥妥善抄存离线备份。
3. **打视频电话或网课时会自动抢占摄像头吗？**
   不会。抓拍前会检测 Windows `ConsentStore` 摄像头占用状态，检测到微信、腾讯会议、Zoom、OBS 或浏览器正在使用摄像头时会自动礼让跳过。
4. **系统盘或数据盘会被塞满吗？**
   不会。后台每 5 分钟执行一次双上限轮替检查：自动删除超过 7 天的记录；当数据目录达到 $19.2\text{ GB}$ 时按最旧小时桶滚删至 $18.0\text{ GB}$ 以下，严格封顶在 $20\text{ GB}$ 内。
5. **配置文件与路径解析顺序是什么？**
   按优先级依次为：环境变量（`PC_AUDIT_DATA_DIR` 等） $\rightarrow$ 安装目录 `{app}\config.json` $\rightarrow$ `%LOCALAPPDATA%\PCActivityAudit\config.json` $\rightarrow$ 动态默认值（`%LOCALAPPDATA%\PCActivityAudit\Vault` 与 Windows Known Folders 动态桌面/文档/下载目录）。

---

## 技术评审与开源协议

- 详细代码安全审查、并发治理与优化前后基准实测数据请参阅：[REVIEW_REPORT.md](REVIEW_REPORT.md)
- 版本更新历史请参阅：[CHANGELOG.md](CHANGELOG.md)
- 本项目依据 **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)** 协议开源；任何修改并二次分发本软件或其衍生作品的行为均须遵守 GPL-3.0 开源义务。
- 随独立安装包分发的第三方组件（含遵循 LGPL-3.0 的 `PySide6-Essentials / Qt 6` 动态库）许可与合规说明详见：[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。
