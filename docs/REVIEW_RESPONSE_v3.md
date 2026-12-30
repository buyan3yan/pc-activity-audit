# PC Activity Audit v3.0.0 外部综合审查逐项复核与修复说明

本文档记录项目维护者对外部综合审查与卡顿优化报告逐字源码复核的结论、已落地的全部修复与本机 Windows 实测数据，以及对其中不实、夸大或超出版本范围建议的逐条技术回应。

---

## 一、经源码复核确认属实并已修复的 16 项问题

全部 16 项经逐行核验确认成立的缺陷与性能瓶颈已在 `v3.0.0` 中修复，并在 [tests/test_v3_review_regressions.py](../tests/test_v3_review_regressions.py) 中固化为自动化回归测试，全套测试集扩展至 51 项且在 Windows 环境下全部通过。

| 编号 | 审查报告指出的问题 | 源码复核结论 | v3.0.0 修复方案 | 涉及核心文件 |
| :--- | :--- | :--- | :--- | :--- |
| **1** | 设置弹窗切换后台记录时发出多余 `dataChanged`，触发主界面全量重建 | 属实，`dialogs.py` 末尾误发 `dataChanged.emit()` | 移除 `dataChanged.emit()`，改为发射轻量 `recordingToggled` 与 `statusChanged`，仅刷新侧栏状态 | `gui/dialogs.py`, `gui/main_window.py` |
| **2 (R01)** | 停录不可靠：主线程同步探活、忽略启停失败、5 分钟计划任务可复活采集器 | 属实，`main_window.py` 同步调用 `is_collector_running()`，`collector.py` 启动未查 `recording_enabled` | 启停全流程移入后台线程并校验真实进程状态，失败时回滚复选框并诚实报错；`collector.py` 启动入口检查 `recording_enabled == "0"` 立即退出 | `collector.py`, `gui/__init__.py`, `gui/dialogs.py`, `gui/main_window.py` |
| **3** | 设置弹窗串行等待 `schtasks`、晚到探测覆盖用户操作、打开即建写库句柄、关闭未 `deleteLater`、深度锁定同步阻塞 | 属实 | 拆分后台记录与开机自启双独立异步加载并加代数与 `_user_edited_*` 保护；区分自启未知状态 `None`；读取设置改用只读连接；`MainWindow` 统一追踪并 `deleteLater`；深度锁定改为异步 | `security_acl.py`, `gui/__init__.py`, `gui/dialogs.py`, `gui/main_window.py` |
| **4** | 全局检索 `Ctrl+K` 回车触发两次、缺错回调永久加载、有帧隐藏窗口记录、清空被旧结果覆写、未转义 `LIKE` 通配符 | 属实 | 关闭按钮 `autoDefault/default`；补充错误回调并清理加载提示；改为 `if sp:` 并列显示；监听 `textChanged` 递增代数；使用 `escape_like()` 与 `ESCAPE '\'` | `gui/__init__.py`, `gui/dialogs.py` |
| **5** | 事件流与异常列表 `setItemWidget` 控件爆炸、时间轴每次重绘重算统计、摄像头并发 200 缩略图、隐藏统计表重复填行 | 属实 | 新增 `EventFeedModel` 与 `EventFeedDelegate` 替换所有 `QListWidget`，时间轴支持 `(ts, id)` 数据库游标分页；时间轴增加静态图层 `QPixmap` 缓存；摄像头改为视口感知有界懒加载；统计表隐藏时延迟填充 | `gui/event_model.py`, `gui/timeline_widget.py`, `gui/views_replay.py`, `gui/views_alerts.py`, `gui/views_camera.py`, `gui/views_stats.py` |
| **6 (R09)** | 回放命中缓存时未递增 `_render_gen`，旧帧异步解码完成后覆盖当前画面；拖拽无队列合并与内存上限 | 属实 | 在 `_render_current_frame` 入口无条件递增 `_render_gen`；实现 1 活跃加 1 待决合并解码队列与 $96\text{ MiB}$ 缓存预算；偏差超 $15\text{ s}$ 显示最近帧时间差提示 | `gui/views_replay.py` |
| **7 (R11)** | 安全锁定时 `ZoomDialog` 等模态弹窗未关闭，内存明文图残留在屏幕上 | 属实 | `MainWindow` 维护 `_session_gen` 与 `_open_dialogs`，`lock()` 时立即关闭并清理全部打开弹窗及四视图内存缓存，阻断迟到异步回调 | `gui/dialogs.py`, `gui/main_window.py`, `gui/views_*.py` |
| **8 (R02 / R14)** | 全量清空先计数后 `ignore_errors=True` 虚报成功；删照片失败仍删数据库行 | 属实 | 全量清空改为逐文件验证不存在后再计入删除数并回报 `failed_file_count`、`vacuum_ok` 与 `mirror_cleared`；新增 `delete_camera_photo_safe()` 校验磁盘删除成功后才删库行 | `collector.py`, `db.py`, `gui/dialogs.py`, `gui/views_camera.py` |
| **9** | 卸载 `/PURGEVAULT` 无归属校验直接 `DelTree`，共用目录存在误删风险 | 属实 | 采集器写入 `.pca_vault_marker` 归属标记；`installer.iss` 校验该标记并拒绝根目录与用户主目录，仅清理受管文件与子目录，镜像日志仅删文件自身 | `config.py`, `collector.py`, `packaging/installer.iss` |
| **10 (R13 / R15)** | 安全异常将 `SEC_LOGON_FAIL` 误计入解锁统计，且 `LIMIT 500` 截断 KPI 计数 | 属实 | 拆出独立「登录验证失败」指标卡并将短时安全桌面剔除出解锁统计；5 项 KPI 改由全库 `SELECT COUNT(*)` 独立计算 | `gui/views_alerts.py`, `gui/main_window.py` |
| **11 (R05)** | Windows 事件日志倒序扫 2500 条后用最大号当水位，积压日志被永久跳过；缺现代待机唤醒监听 | 属实 | 改用 `EVENTLOG_FORWARDS_READ \| EVENTLOG_SEEK_READ` 正向连续游标并原子提交水位，检测日志清空与缺口；`win_hook.py` 增加隐藏消息窗监听 `WM_POWERBROADCAST` | `win_events.py`, `db.py`, `win_hook.py`, `collector.py` |
| **12 (R06 / R07 / R10)** | 跨小时时长全归起始小时、500 条截断 24 小时图、历史日仍显示今日时长、乱序钩子产生负时长 | 属实 | 新增 `compute_hourly_minutes()` 精确按本地小时边界裁剪并合并重叠区间；查询全天相交区间去 500 上限；标题显示所选日期活跃时长；`collector.py` 单调钳制 `end_ts >= start_ts` | `gui/chart_widget.py`, `gui/views_stats.py`, `gui/main_window.py`, `collector.py` |
| **13 (R08)** | 切日无代数保护；12 秒轮询共享 `_loading_gen` 吞掉 `reload_all()` 且最小化时仍每 12 秒全盘扫目录 | 属实 | 拆分 `_status_gen`、`_day_gen`、`_alerts_gen` 与 `_pending_day_reload`；隐藏或最小化时暂停轮询；轮询复用 `meta.total_bytes` 缓存，未读标记改为异步写库 | `gui/main_window.py` |
| **14 (R12)** | 忽略列表原始字符串含双反斜杠 `r"\.git\\"` 永不匹配普通 Windows 路径 | 属实 | 新增 `config.is_path_ignored()` 执行规范化目录前缀与精确路径分量匹配，正确忽略 `.git`、`.venv`、`node_modules` 与 `AppData\Local\Temp`，且不误伤 `.github` 或 `node_modules_backup` | `config.py`, `collector.py` |
| **15 (R03 / R04 / 7.1)** | 静止画面每秒全屏抓图比对；临界日期目录过期文件成孤儿；超容量上限后仍继续写盘 | 属实 | 静止画面采样实行 $2\text{ s} \rightarrow 4\text{ s} \rightarrow 6\text{ s}$ 退避；`retention.py` 补充临界日过期单文件物理删除；超上限或剩余磁盘 $< 2\text{ GiB}$ 时写入 `quota_paused=1` 暂停新增图像写入 | `collector.py`, `retention.py`, `camera_audit.py`, `db.py` |
| **16** | 测试辅助未排除 `.venv`，`test_gui.py` 轮询初始为 `False` 的标志 | 属实 | `test_hooks_and_privacy.py` 排除 `.venv` 等虚拟环境目录；`SettingsDialog` 新增 `_runtime_toggles_ready` 与 `runtimeTogglesReady` 信号，并更新 `test_gui.py` | `tests/test_hooks_and_privacy.py`, `tests/test_gui.py`, `gui/dialogs.py` |

---

## 二、本机 Windows 实测性能对比

在 Windows 原生环境加载完整应用 QSS 样式表进行实测，对比重构前后关键渲染耗时：

| 测试项 | v2.0.0 旧实现 | v3.0.0 新实现 | 加速比 |
| :--- | :---: | :---: | :---: |
| 事件列表渲染（500 条，Windows 原生 + 全量 QSS） | $203.7\text{ ms}$ | $43.8\text{ ms}$ | $4.7\times$ |
| 事件列表渲染（2000 条，Windows 原生 + 全量 QSS） | $882.0\text{ ms}$ | $25.4\text{ ms}$ | $34.7\times$ |
| 事件列表渲染（2000 条，Offscreen + 全量 QSS） | $654.7\text{ ms}$ | $4.1\text{ ms}$ | $160.1\times$ |
| 时间轴拖拽重绘（1200 帧 + 100 告警点） | 每次全量重算 | 冷构建 $3.07\text{ ms}$ / 拖拽均值 $0.03\text{ ms/帧}$ | 拖拽零卡顿 |

配合数据库首屏 80 条 `(ts, id)` 游标分页，即便单日产生上万条文件与窗口事件，首屏渲染耗时仍稳定在数十毫秒内。

---

## 三、对 4 项不实、夸大或超出范围意见的技术反驳

### 1. 关于「剪贴板承诺与 `gui/auth_gate.py` 调用 `clipboard()` 冲突」
- **反驳结论**：该指责混淆了「后台采集器隐私监听」与「用户主动桌面交互」。
- **代码依据**：后台采集组件 `device_audit.py` 中的 `ClipboardFileCopyMonitor` 严格且仅读取 `win32con.CF_HDROP` 文件路径列表，受 [tests/test_hooks_and_privacy.py](../tests/test_hooks_and_privacy.py) 强制约束，从未访问任何剪贴板文本格式。`gui/auth_gate.py` 中的剪贴板调用仅发生在用户自己按 `Ctrl+V` 粘贴 4 位 PIN，或用户自己点击「复制密钥」按钮备份恢复主密钥时。
- **v3.0.0 处理**：我们未删除合理的用户复制粘贴交互，而是进一步增加了复制恢复主密钥后 $60\text{ s}$ 自动清空剪贴板保护，并在文档中将表述精确化为「后台采集不读取剪贴板文本」。

### 2. 关于「建议默认关闭录屏、摄像头、窗口标题与文件路径采集」
- **反驳结论**：不符合本软件的核心产品定位与用户既定需求。
- **依据说明**：本软件面向个人电脑在宿舍或离座后的防篡改自查场景，若默认关闭核心采集项，用户首次安装并初始化加密保管库后将出现离座期间无记录的假安全状态。安全与知情同意边界已由安装前强制知情同意门禁、保管库初始化前零明文图像落盘硬约束，以及主界面明确的后台记录启停开关加以保障。
- **v3.0.0 处理**：保持初始化后完整采集开启，同时修复了报告中指出的真正隐私缺陷——新增跨全部显示器的可见隐私窗口检测，并将「无痕 / InPrivate 浏览器窗口自动跳过截屏」做成默认开启、用户可自主切换的设置项，密码管理器与网银窗口始终强制跳过。

### 3. 关于「报告中 `32.86 秒` 与 `4.3 秒` 卡顿耗时」
- **反驳结论**：底层 `setItemWidget` 控件膨胀与多余 `dataChanged` 重载确为真实缺陷并已根治，但报告所列 `32.86 秒` 的极端数字并非典型 Windows 桌面表现。
- **实测依据**：外部审查运行于 Linux 容器内的无头 `offscreen` 软件光栅化环境，缺乏 Windows 原生图形加速与字体缓存。在真实 Windows 桌面开启完整 QSS 样式表实测，$2000$ 条事件列表旧实现耗时约 $882.0\text{ ms}$（不足 $1$ 秒，但足以造成肉眼可见的瞬时卡顿），重构为 `QListView` 模型代理后降至 $25.4\text{ ms}$。

### 4. 关于「建议新增离座摘要首页、FTS5 全文索引与双播放模式」
- **反驳结论**：明确超出 `v3.0.0` 迭代范围。
- **依据说明**：本次 `v3.0.0` 迭代的核心目标是以真实缺陷修复与性能优化为主，产品功能仅新增用户明确要求的「自定义存储轮替天数与容量上限」及「无痕浏览器跳过开关」。引入 FTS5 索引会额外放大数据库体积并增加迁移复杂度，重构首页则属于交互范式变更，故本版本不予采纳。
