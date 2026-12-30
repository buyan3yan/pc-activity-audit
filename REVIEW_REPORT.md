# PC Activity Audit 全局代码、安全与架构评审报告

**评审与优化日期**：2026-12-30  
**目标版本**：`v2.0.0`（纯原生桌面端重构、内核安全与并发加固、自包含安装器）  
**评审方法**：静态全库审计 + 只读现网基线采测 + 多线程并发与加密基准测试 + 自动化测试集 + 零 PII 二进制审计 + 隔离沙盒全生命周期验证  

---

## 1. 评审范围与现网基线快照

本次全局评审覆盖本地安全审计终端（PC Activity Audit）全部采集端、数据库存储层、双层加密保险箱、Win32 系统钩子、保留与清理引擎、桌面控制台、构建打包脚本及运行环境。全部基线采测均在**严格只读**前提下完成，未对 `<VAULT_DIR>` 数据仓实施任何写入或破坏性操作。

根据基线基准采测快照：

1. **旧版守护进程基线**：`pythonw.exe`，常驻内存（RSS）为 $65.25\text{ MB}$（初始单秒采样 $51.68\text{ MB}$），空闲 CPU 采样为 $0.0\%$；旧版在 `collector.py` 中内嵌启动了本地 HTTP 服务（`127.0.0.1` 本地端口）与 `static/index.html`（1,878 行浏览器模板）。
2. **参考数据仓体量（`<VAULT_DIR>`）**：
   - `audit.db`：$753,664\text{ B}$（初期快照 $724,992\text{ B}$）
   - `audit.db-wal`：$4,136,512\text{ B}$（约为数据库主文件体积的 $5.49\times \sim 5.71\times$）
   - `audit.db-shm`：$32,768\text{ B}$
   - `frames/`：共 $783$ 个 `.jenc` 加密截图文件，累计 $125,426,703\text{ B}$
   - `camera/`：共 $5$ 个 `.jenc` 加密访客抓拍文件，累计 $599,482\text{ B}$
3. **现网数据库 Schema 与记录基数**：`PRAGMA user_version = 0`、`PRAGMA auto_vacuum = 0`、`PRAGMA journal_mode = wal`；5 张核心业务表记录数为 `window_spans` $500$ 条、`events` $1,537$ 条、`frames` $783$ 条、`camera_photos` $5$ 条、`meta` $8$ 条。

---

## 2. 全局审计发现（按维度分类与实证定位）

### 2.1 路径泛化与配置耦合缺陷
- **个人路径与端口硬编码**：基线扫描在 6 个文件中共检出 $35$ 处个人用户目录路径与旧本地端口硬编码（包含开发机个人用户名、用户盘符路径、固定数据盘目录与旧本地监听端口），分布于旧版 `config.py`（硬编码 `DATA_DIR`、`MIRROR_LOG_PATH` 与 `WATCH_PATHS`）、`collector.py`、`README.md` 及 3 个 `.bat` 启停脚本中，导致程序无法跨机器或跨用户迁移。
- **导入期路径绑定僵化**：旧版 `vault_crypto.py` 在模块导入阶段直接计算 `PUB_KEY_PATH = config.DATA_DIR / "vault_pub.key"` 并作为函数默认参数；旧版 `db.py` 的 `_get_mirror_log()` 首次调用后即缓存全局单例。运行时或沙盒测试动态切换 `DATA_DIR` / `MIRROR_LOG_PATH` 后仍会命中旧路径。
- **Python 标准库字节码路径泄露风险**：在宿主环境 Python `3.14.7` 下实测 `json.loads.__code__.co_filename` 指向个人用户目录前缀 `<PYTHON_HOME>\...`。若直接使用用户目录 Python 构建 PyInstaller 产物，会将本机用户名写入 `PYZ` 归档中的每一个 `.pyc` 代码对象。

### 2.2 SQLite 并发锁竞争与 WAL 无限膨胀
- **历史锁报错实证**：`<VAULT_DIR>\service.log` 历史日志中明确记录了 `[ERROR] audit: Retention check failed: database table is locked`。
- **`auto_vacuum` 失效与无版本管理**：旧版 `db.py` 虽在 `SCHEMA_SQL` 中写入了 `PRAGMA auto_vacuum = INCREMENTAL;`，但未在建表前或执行 `VACUUM` 时生效，实测现网 `audit.db` 的 `PRAGMA auto_vacuum` 仍为 $0$，`PRAGMA user_version` 为 $0$。
- **只读连接不安全**：旧版 `open_readonly_db()` 使用普通 `sqlite3.connect(str(db_path))`，既未启用 `?mode=ro` URI 只读标记与 `PRAGMA query_only = ON`，也未设置 `PRAGMA busy_timeout = 15000`，存在误写风险与瞬时锁冲突风险。
- **WAL 截断不足与冗余 DDL**：旧版 `AuditDB` 每次实例化均执行完整 `executescript(SCHEMA_SQL)` 触发隐式提交；`prune_older_than()` 仅执行 `PRAGMA wal_checkpoint(PASSIVE)`，在存在只读会话时无法截断 WAL，导致 `audit.db-wal` 长期膨胀至 $4.1\text{ MB}$ 以上；`set_camera_settings()` 两次写 `meta` 表未包裹在同一事务内。

### 2.3 Windows ACL、加密完整性与抗篡改缺陷
- **非原子密钥写入**：旧版 `auth.py` 在写入 `vault_pub.key`、`vault_master.json`、`vault_pin.json` 和 `vault_pin_cache.bin` 时直接使用 `write_text` / `write_bytes`，若在写入中途发生断电或强杀，极易损坏密钥文件导致保险箱无法解锁。
- **PIN 失败计数可被本地清零绕过**：旧版 `auth.py` 将 `fails` 失败次数明文保存在 `vault_pin.json` 中，攻击者若能访问该 JSON 并手动改回 `"fails": 0`，即可绕过连续 $5$ 次错误熔断限制；同时主密钥锁定状态 `_master_fails` 与 `_master_locked_until` 仅驻留内存，进程重启即失效。
- **明文屏幕帧降级落盘**：旧版 `collector.py` 在未初始化 `vault_pub.key` 时会将屏幕截图回退保存为明文 `.jpg`，与 `camera_audit.py` 严格拒绝明文人脸照片落盘的安全标准不一致。
- **目录与镜像日志权限未由代码主动加固**：缺少在任意新建自定义 Vault 目录上自动施加受保护 DACL（`PROTECTED_DACL_SECURITY_INFORMATION`）及对镜像日志设置 `+H` 隐藏属性和原子轮替的底层模块。

### 2.4 采集效率、边界条件与资源稳定性
- **全量进程轮询开销**：旧版 `collector.py` 每 $2.0\text{ s}$ 调用 `psutil.process_iter(["pid", "name", "exe"])` 遍历全部系统进程（约 $263 \sim 270$ 个），即使绝大部分 PID 未变化仍反复打开进程句柄。
- **网络驱动器与光驱 I/O 阻塞**：`get_logical_drives_info()` 对 `DRIVE_REMOTE`（类型 `4`）和 `DRIVE_CDROM`（类型 `5`）同样执行 `GetVolumeInformationW` 与 `shutil.disk_usage`，在断连映射盘符上可能产生数秒阻塞。
- **锁屏初始状态与窗口跨度刷新噪音**：若守护进程启动时工作站已处于锁屏状态，`_lock_start_ts` 保持为 $0.0$，解锁后会上报异常的 $999.0\text{ s}$ 占位锁屏时长；`_record_window_span()` 在画面与窗口均无变化时仍每 $5.0\text{ s}$ 提交一次 `extend_window_span`，制造不必要的 WAL 写入。
- **剪贴板竞争、事件日志回绕与内存集合增长**：`ClipboardFileCopyMonitor.poll()` 在调用 `OpenClipboard()` 成功前即更新 `_last_seq`，遇到剪贴板短暂占用会永久漏掉当次 `FILE_COPIED` 事件；`win_events.py` 在系统安全日志被清空或循环覆盖（`RecordNumber < last_id`）时会提前终止；`win_hook.py` 的 `_last_explorer_path_by_hwnd` 与 `collector.py` 的 `_recent_proc_starts` 缺少过期句柄/条目清理；`camera_audit.py` 仅忽略 `python.exe`/`pythonw.exe`，未忽略冻结后的可执行文件名；`retention.py` 在未触发容量淘汰时仍二次遍历目录树。

### 2.5 Web UI 耦合与架构安全风险
- 旧版通过 `collector.py` 内嵌 `web_server.py` 监听 `127.0.0.1:18765` 并由浏览器渲染 `static/index.html`，暴露了本地 HTTP 端口与跨源访问面，既不符合纯原生桌面软件形态，也增加了独立自包含打包的复杂度与安全审计面。

---

## 3. 已实施的架构重构与优化措施

### 3.1 M1：核心引擎、本地 Named Pipe IPC 与安全加固
1. **动态配置与 Known Folders 解析（`config.py`）**：彻底清除个人路径与 `18765` 端口配置；实现环境变量 $\rightarrow$ `{app}\config.json` $\rightarrow$ `%LOCALAPPDATA%\PCActivityAudit\config.json` $\rightarrow$ `SHGetKnownFolderPath` 动态默认路径的四级优先级解析；提供 `get_config()` / `reload_config()`，消除 `vault_crypto.py` 与 `db.py` 的导入期路径锁定。
2. **Windows ACL 与崩溃安全原子 I/O（`security_acl.py`）**：新增 `harden_private_dir()` / `harden_private_file()`，基于 `PROTECTED_DACL_SECURITY_INFORMATION` 仅授权当前用户 SID、`NT AUTHORITY\SYSTEM` 与 `BUILTIN\Administrators`；新增同目录临时文件 + `os.fsync` + `os.replace` 原子写原语及任务计划 XML 开关辅助接口（`is_autostart_enabled` / `enable_autostart_task` / `disable_autostart_task`）。
3. **SQLite WAL 并发与生命周期治理（`db.py`、`migration.py`）**：所有读写与只读连接强制配置 `PRAGMA busy_timeout = 15000`；`open_readonly_db()` 严格使用 URI `?mode=ro` 与 `PRAGMA query_only = ON`；仅在 `user_version < 2` 或表缺失时运行建表 DDL；`prune_older_than()` 在 WAL 超过 $2\text{ MB}$ 时执行 `PRAGMA wal_checkpoint(TRUNCATE)` 与 `PRAGMA incremental_vacuum(200)`；`set_camera_settings()` 合并为单锁单事务；`migration.py` 提供 `v1 -> v2` 无损升级（启用 `auto_vacuum = INCREMENTAL` + `VACUUM` + `user_version = 2`）、SHA-256 只读备份与失败自动回滚。
4. **保险箱 PV2 防篡改与密钥卫生（`auth.py`、`vault_crypto.py`）**：全量密钥与配置改用原子写入；将 PIN 失败计数以 `b"PV2" + fails` 格式封装入 Windows DPAPI 密文块（`vault_pin_cache.bin`），鉴权取 $\max(\text{json\_fails}, \text{dpapi\_fails})$ 并在 `audit.db` `meta` 中强制启用 `pin_v2_enforced = "1"` 防降级回退；主密钥锁定时间戳 `master_locked_until` 持久化至 SQLite `meta` 跨重启有效；`migrate_plaintext_jpgs_to_jenc()` 采用原子落盘与批量提交。
5. **采集器降噪与严格隐私不变量（`collector.py`、`device_audit.py`、`win_events.py`、`win_hook.py`、`camera_audit.py`、`retention.py`）**：
   - 移除 `web_server.py` 与端口监听，改为 DACL 限定的本地命名管道 `ControlPipeServer` / `ControlPipeClient`（`ipc.py`，最大 $8$ 并发工作线程、$64\text{ KB}$ 行帧、`ping` / `camera_test` / `camera_trigger` / `camera_reload` / `vault_reload` / `log_event` / `prune_now` / `purge_all` / `trigger_frame` / `shutdown`）。
   - **严格零明文图片落盘**：未配置 `vault_pub.key` 时，`collector.py` 与 `camera_audit.py` 一律拒绝将明文 `.jpg` 写入磁盘，仅记录限频提示并保持文本时间线审计，待用户在 GUI 初始化保险箱后经 Named Pipe `vault_reload` 立即激活加密抓屏。
   - 实现 PID 差量进程轮询、跳过 `DRIVE_REMOTE` / `DRIVE_CDROM` 慢 I/O、启动态锁屏时间戳校准、$15.0\text{ s}$ 窗口跨度刷新节流、剪贴板 `OpenClipboard()` 后置序号更新、安全日志回绕重置、死窗口 HWND 与过期进程缓存清理，以及 `os.scandir` 单遍目录统计与防重复遍历。

### 3.2 M2：纯原生 PySide6 桌面端重构
- 完全删除 `web_server.py`、`static/index.html` 与旧 `.bat` 脚本，基于 `PySide6-Essentials`（严格排除 `QtWebEngine`、`QtQml`、`QtQuick`、`QtPdf`、`QtMultimedia`）实现 `gui_app.py` 与 `gui/` 模块群（`theme.py`、`auth_gate.py`、`main_window.py`、`timeline_widget.py`、`chart_widget.py`、`views_replay.py`、`views_alerts.py`、`views_camera.py`、`views_stats.py`、`dialogs.py`）。
- 保留 Apple macOS 极简设计美学（默认浅色模式，支持深色模式切换并持久化至 SQLite `meta`，同步调用 Win32 `DwmSetWindowAttribute` 适配标题栏），全部 `.jenc` 解密均在内存中完成并直接渲染为 `QPixmap`。
- 耗时操作（测试抓拍、数据清理、全局销毁、批量解码）通过 `QThreadPool` 后台工作器异步执行；引入简洁的系统托盘与**二值启停控制**（“后台自动记录”开/关与“开机自动静默启动”开/关），并统一润色全套半正式简洁中文界面文案。

### 3.3 M3 & M4：自动化测试、洁净打包与隔离沙盒验证
- **自动化测试集（`tests/`）**：覆盖 7 个测试文件共 $41$ 项自动化用例（包含 $32$ 项核心测试：密码学、两级鉴权与 PV2 防篡改、SQLite WAL 并发与 7 天 / 20 GB 保留策略、R5 静态 AST 零键盘记录/零剪贴板文本/零 HTTP 审计、v1 $\rightarrow$ v2 迁移与强行注错回滚、PySide6 端到端 UI 自动化，以及 Gate 2 新增的 `tests/test_challenger_regressions.py` $9$ 项对抗回归测试，验证 PV2 降级与无 DB 防护、主密钥跨重启锁定、命名管道高并发/超长帧拦截、并发 `purge_all` 竞态、只读 WAL+SHM 回滚及零套接字/零明文落盘），全部在隔离临时目录运行。
- **洁净环境构建与零 PII 校验（`packaging/`、`scripts/verify_zero_pii.py`）**：通过中性根目录复制干净 Python `3.14` 运行时并清除含用户路径的 `.pyc`，在 `pc_audit.spec` 中对 `PYZ` 代码对象执行 `co_filename` 路径前缀剥离；经 `Inno Setup 6` 编译生成独立 GUI 安装包 `dist/PCActivityAudit-Setup.exe`，并在安装向导首步设置强制《安全声明与知情同意》拦截页（未勾选同意时“下一步”禁用，取消或关闭则零文件、零任务、零快捷方式退出）。
- **独立沙盒实测（`scripts/verify_sandbox.py`）**：在剔除系统 Python `PATH` 并隔离任务名、管道名、互斥锁的沙盒环境中，通过 Win32 UI 自动化实测验证“拒绝同意退出（零写入）$\rightarrow$ 自定义路径静默安装与独立启动 GUI/采集器（无系统 Python、端口 `18765` 关闭、零网络套接字）$\rightarrow$ 活动采集器状态下运行 `unins000.exe` 干净卸载”。

---

## 4. 实测前后对比指标

### 4.1 核心性能、并发与代码卫生度对比（来源：`BASELINE_METRICS.json` vs. `AFTER_METRICS.json`）

| 评估维度 | 指标项 | 优化前（Before） | 优化后（After） | 变化说明 |
| :--- | :--- | :---: | :---: | :--- |
| **进程轮询效率** | 10 轮平均耗时（`full_iter` $\rightarrow$ `pid_diff`） | $2.843\text{ ms}$ ($270$ 进程) | $1.863\text{ ms}$ ($263$ 进程) | **$-34.47\%$**（仅查询新增 PID） |
| **进程轮询尾延迟** | P95 耗时 | $3.093\text{ ms}$ | $2.008\text{ ms}$ | **$-35.08\%$** |
| **SQLite 并发稳定性** | 200 并发写 + 并发读错误数 | $0$ 写错误 / $0$ 读错误 | $0$ 写错误 / $0$ 读错误 | 并发压测零锁错误 |
| **SQLite 只读隔离** | `open_readonly_db()` 拦截误写 | `False`（允许写入） | `True`（强制拦截） | URI `?mode=ro` + `query_only=ON` 生效 |
| **SQLite WAL 收缩** | 清理后 `wal_bytes_after_prune` | 未截断（现网 $4.14\text{ MB}$） | $0\text{ B}$ | `wal_checkpoint(TRUNCATE)` 彻底归零 |
| **保留扫描效率** | 1,000 文件目录扫描耗时 | $76.682\text{ ms}$ | $43.550\text{ ms}$ | **$-43.21\%$**（`os.scandir` 单遍 + 免二次遍历） |
| **加密吞吐（1080p JPEG）** | `X25519 + AES-256-GCM` 均值 | 加密 $0.067\text{ ms}$ / 解密 $0.059\text{ ms}$ | 加密 $0.093\text{ ms}$ / 解密 $0.087\text{ ms}$ | 维持 $<0.1\text{ ms}$ 亚毫秒级内存加密 |
| **旧 Web 服务端** | `web_server.py` 与 `static/index.html` | 存在（监听 `127.0.0.1:18765`） | **已彻底移除** | 零 HTTP 服务、零浏览器依赖 |
| **代码库硬编码扫描** | 源码/脚本文本个人路径与端口命中 | $35$ 处（6 个文件） | $12$ 处（当时尚未重写的旧版 `README.md` 占 $11$ 处，`packaging/build_installer.py` 防御性 `.pyc` PII 清除标记 `b"d:\\users\\"` 占 $1$ 处；**产品源码 $0$ 处**） | 本阶段重写 `README.md` 后产品与文档均清零 |
| **原生 GUI 实测** | PySide6 离屏冷启动耗时 | 不适用（旧为浏览器网页） | $99.32\text{ ms}$ | 原生桌面秒开 |
| **原生图像渲染** | `.jenc` 解密至 `QPixmap` 耗时 | 不适用 | 均值 $6.750\text{ ms}$ / P95 $7.841\text{ ms}$ | 流畅支撑时间轴 $1\times \sim 10\times$ 回放 |

### 4.2 打包体积、零 PII 审计与沙盒实测结果（M4 实测门禁）

| 门禁检查项 | 实测结果 | 验收判定 |
| :--- | :--- | :---: |
| **自动化测试集（`pytest`）** | `tests/` 下共 $41$ 项测试用例（含 $32$ 项核心测试与 `test_challenger_regressions.py` $9$ 项 Gate 2 对抗回归测试） | **通过（Gate 1/2 复核）** |
| **自包含安装器体积** | `dist/PCActivityAudit-Setup.exe` 为 **$39.21\text{ MB}$**（Inno Setup `lzma2/normal` 固实压缩） | **通过** |
| **展开运行载荷体积** | `dist/PCActivityAudit/`（双 `.exe` 共享 `_internal/` Python 3.14 + Qt6）为 **$125.63\text{ MB}$** | **通过** |
| **Zero-PII 二进制与归档扫描** | 扫描源码暂存树、`dist/`、全部 `PYZ` 字节码 `co_filename`、Inno 暂存树及 `Setup.exe`：PII 命中 **$0$ 处**，禁用数据/密钥/Web 组件文件 **$0$ 个** | **通过** |
| **沙盒：知情同意拒绝测试** | 未勾选同意时“下一步”按钮禁用；点击取消退出后安装目录、Vault 目录、计划任务、桌面/开始菜单快捷方式均为 **$0$** | **通过** |
| **沙盒：无系统 Python 安装运行** | 剥离系统 Python `PATH` 后，使用 `/ACCEPTCONSENT=1` 安装至自定义目录；`PCActivityAuditCollector.exe` 命名管道 `ping` 正常，生成 `audit.db`，`PCActivityAudit.exe` 正常启动且零网络套接字、端口 `18765` 关闭 | **通过** |
| **沙盒：干净卸载测试** | 在采集器运行状态下静默执行 `unins000.exe`，自动终止双进程并彻底删除二进制、`_internal/`、`config.json`、快捷方式与沙盒计划任务，同时默认保留用户 Vault 数据 | **通过** |

---

## 5. 就地升级与安全回滚方案

为确保已有旧版数据仓（`<VAULT_DIR>`）中的加密画面、访客抓拍、全部 X25519 主密钥/PIN 文件及历史 `audit_mirror.log` 零丢失，就地升级脚本 `scripts/in_place_upgrade.py` 按“先停服取证、再只读备份、后安装迁移、失败自动回滚”的原子协议设计并已完成端到端验收：

1. **前置门禁与任务静默**：校验 `dist/PCActivityAudit-Setup.exe` 与 `<VAULT_DIR>\audit.db` 就绪；导出并临时禁用现有 `\PCActivityAuditDaemon` 计划任务防止 5 分钟心跳复活旧进程；优雅停止旧版 `collector.py` 并等待句柄完全释放以静默 SQLite WAL。
2. **只读 SHA-256 验证备份**：调用 `migration.create_verified_backup()` 生成 `<VAULT_DIR>_backup_<timestamp>`，完整备份 `audit.db*`、密钥文件、`frames/`、`camera/`、`service.log`、现存 `audit_mirror.log` 及导出的计划任务 XML，生成逐文件 SHA-256 清单与 5 表记录基数，并施加受保护用户 ACL 与 `+R` 只读属性。
3. **二进制部署与配置保留**：静默运行 `PCActivityAudit-Setup.exe` 将原生双端二进制安装至 `%LOCALAPPDATA%\PCActivityAudit`（保持用户既有 `<VAULT_DIR>` 为 `data_dir`，并在 `{app}\config.json` 中精确保留既有 `mirror_log_path`）。
4. **Schema 无损升级与后置核验**：执行 `migration.migrate_schema()`（`wal_checkpoint(TRUNCATE)` $\rightarrow$ `auto_vacuum = INCREMENTAL` $\rightarrow$ `VACUUM` $\rightarrow$ `user_version = 2` $\rightarrow$ `pin_v2_enforced = 1`），核验 `PRAGMA integrity_check == "ok"`、`user_version == 2`、`auto_vacuum == 2`、5 张表记录数不低于升级前计数、`.jenc` 头部有效、新版 `PCActivityAuditCollector.exe` 命名管道 `ping` 正常、旧本地端口关闭且 `PCActivityAudit.exe` 正常启动。
5. **异常自动回滚**：安装、迁移或后置核验任一环节发生异常时，脚本立即终止新进程，通过 `migration.rollback_from_backup()` 自动清除 `+R` 属性并按 SHA-256 清单完整还原 `<VAULT_DIR>`、`audit_mirror.log` 及原始 `\PCActivityAuditDaemon` 计划任务，确保已有数据安全无损。
