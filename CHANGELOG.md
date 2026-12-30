# 更新日志 / Changelog

All notable changes to **PC Activity Audit** will be documented in this file.

## [v3.0.0] - 2026-12-31

### 全面审查修复、界面卡顿治理与自定义存储轮替 / Audit Remediation, UI Performance & Custom Retention

#### 新增功能 / Added
- **自定义存储轮替与容量保护**：支持在「安全与设置」中自由配置保留天数 $1\text{–}365$ 天与容量上限 $1\text{–}500\text{ GiB}$，默认 $7$ 天 / $20\text{ GiB}$，内置常用快捷档位并实时热生效。当清理后仍超上限或磁盘可用空间低于 $2\text{ GiB}$ 时自动暂停新增图像写入并展示顶部提醒横幅，文本审计事件继续保留。
- **可选无痕浏览器跳过截屏开关**：在「安全与设置」中新增「无痕 / InPrivate 浏览器窗口自动跳过截屏」复选框，默认开启并支持热生效；密码管理器与网银窗口始终强制跳过。
- **轻量原地升级包**：除完整安装包 `PCActivityAudit-Setup-v3.0.0.exe` 外，同步发布轻量升级包 `PCActivityAudit-Upgrade-v3.0.0.exe`，支持 `v2.0.0` 用户快速原地无损升级，内置 `SHA-256` 只读备份与失败自动回滚。

#### 界面流畅度与并发竞态修复 / UI Performance & Concurrency Fixes
- 将时间轴事件流与安全异常列表从 `QListWidget + setItemWidget` 重构为 `QListView + EventFeedModel + EventFeedDelegate`，结合数据库 `(ts, id)` 游标分页，Windows 原生界面 $2000$ 条记录加载耗时由 $882.0\text{ ms}$ 降至 $25.4\text{ ms}$。
- 为时间轴控件增加静态图层 `QPixmap` 缓存，拖拽重绘耗时降至 $0.03\text{ ms/帧}$；增加解码请求合并队列与 $96\text{ MiB}$ 帧缓存内存预算，并修复命中缓存时未递增渲染代数导致旧帧覆盖的竞态问题（R09）。
- 拆分状态轮询、按日加载、异常加载、抓拍加载与会话锁定代数计数器，彻底消除 12 秒状态轮询吞掉手动刷新的问题与快速切日串台问题（R08）；最小化至托盘后自动暂停状态轮询，日常轮询直接读取缓存容量元数据避免频繁全盘扫描。
- 摄像头缩略图改为视口感知的有界并发懒加载，屏幕统计明细表改为隐藏页延迟填充，未读标记改为异步写入。
- 修复全局检索弹窗 `Ctrl+K` 回车触发两次、异常未结束加载提示、有截屏时隐藏窗口记录、清空输入框后旧结果回写以及 `LIKE` 通配符 `%`/`_` 未转义等 7 项交互缺陷。
- 修复设置弹窗切换后台记录时错误触发全量界面重建的问题，拆分后台记录与开机自启查询避免 `schtasks` 拖慢状态显示，并区分自启状态未知与未启用。

#### 安全边界、正确性与安装卸载加固 / Security, Accuracy & Installer Hardening
- **严格停录约束（R01）**：移除主线程同步探活，校验启停返回结果并对停止失败诚实报错；采集器启动入口校验 `recording_enabled == "0"` 后立即退出，防止 5 分钟计划任务或重启复活。
- **锁定完整清场（R11）**：安全锁定或超时自动锁定时，立即关闭全部已打开子弹窗（含全屏高清放大窗口 `ZoomDialog`、检索框与设置框）并清空内存密文与视图数据，同时阻断迟到异步回调。
- **真实删除回执（R02 / R14）**：全量清空与单张摄像头照片删除均先核验磁盘文件已物理删除，再更新统计计数或删除数据库行；文件被占用时保留数据库记录并明确提示。
- **多显示器隐私扫描**：截屏前通过 `EnumWindows` 与 `DWMWA_CLOAKED` 检测所有显示器上可见且未最小化的敏感窗口。
- **边界过期清理与日志同步（R03 / R05）**：补齐临界日期目录内的单文件过期物理删除；Windows 事件日志改用正向连续游标 `EVENTLOG_FORWARDS_READ | EVENTLOG_SEEK_READ` 并原子提交水位，修复大积压日志跳号漏读，同时新增 `WM_POWERBROADCAST` 兼容 Windows 11 S0ix 现代待机唤醒。
- **统计口径与路径过滤（R06 / R07 / R10 / R12 / R13 / R15）**：精确拆分跨小时与跨午夜窗口时长、移除 500 条查询上限、修正历史日期活跃时长标签、钳制乱序钩子时间戳、改用精确路径分量匹配修复 `.git`/`.venv`/`node_modules` 忽略规则、拆分 `SEC_LOGON_FAIL` 独立指标并改用全库 `COUNT(*)`。
- **静止画面采样退避与安全卸载**：静止屏幕采样执行 $2\text{ s} \rightarrow 4\text{ s} \rightarrow 6\text{ s}$ 退避；卸载 `/PURGEVAULT` 增加 `.pca_vault_marker` 归属标记校验与根目录保护，防止误删共用目录无关文件。
- 自动化测试集由 $41$ 项扩展至 $51$ 项并全量通过。

---

## [v2.0.0] - 2026-12-30

### 首个公开开源版本 / Initial Public Open-Source Release (GNU GPL v3.0)

#### 原生桌面应用与架构升级 / Native Desktop GUI & Architecture
- 基于 **PySide6-Essentials** 重写为纯原生 Windows 桌面控制台 `PCActivityAudit.exe` 与低优先级无窗口后台采集器 `PCActivityAuditCollector.exe`，移除本地 HTTP 服务与浏览器网页模板，实现零监听端口运行。
- 采用受当前用户 SID 与 `SYSTEM` DACL 保护的本地 Windows 命名管道 `\\.\pipe\PCActivityAuditControl` 完成双端控制与状态同步。
- 提供浅色与深色模式切换，内置时间轴回放、安全异常、摄像头抓拍、屏幕使用统计四大视图、`Ctrl+K` 全局检索及后台记录与开机自启控制。

#### 加密保管库与隐私安全 / Drop-Box Vault & Privacy Hardening
- 全部屏幕差量帧与摄像头照片均在内存中经 `X25519 + HKDF-SHA256 + AES-256-GCM` 公钥加密落盘为 `.jenc`，杜绝明文图像写入磁盘。
- 双层密码体系包含恢复主密钥（`PBKDF2-HMAC-SHA256` $600,000$ 轮与跨重启锁定）与日常 4 位快捷 PIN（Windows DPAPI 与 `PV2` 防篡改失败计数，连续输错 $5$ 次销毁缓存并抓拍）。
- 通过 Windows 原生 Media Foundation 引擎实现无 OpenCV 依赖的彩色摄像头抓拍，避开红外镜头并在视频通话期间自动跳过。

#### 性能与打包 / Performance & Packaging
- 进程轮询采用 PID 差量比对，目录容量统计采用 `os.scandir` 单遍扫描，SQLite 启用只读隔离 `?mode=ro` 与 WAL 事务优化。
- 提供自包含图形化安装包 `PCActivityAudit-Setup.exe`、知情同意门禁、41 项自动化测试、零个人信息泄露扫描器与隔离沙箱验证脚本。
