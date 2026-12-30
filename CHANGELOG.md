# 更新日志 / Changelog

All notable changes to **PC Activity Audit** will be documented in this file.

## [v2.0.0] - 2026-12-30

### 首个公开开源版本 / Initial Public Open-Source Release (GNU GPL v3.0)

#### 原生桌面应用与架构升级 / Native Desktop GUI & Architecture
- 基于 **PySide6-Essentials** 重写为纯原生 Windows 桌面控制台（`PCActivityAudit.exe`）与低优先级无窗口后台采集器（`PCActivityAuditCollector.exe`），彻底移除本地 HTTP 服务与浏览器网页模板，实现零监听端口运行。
- 采用受当前用户 SID 与 `SYSTEM` DACL 保护的本地 Windows 命名管道（`\\.\pipe\PCActivityAuditControl`）完成双端控制与状态同步。
- 延续 Apple macOS 极简设计风格：默认浅色模式 + 一键深色切换，内置**时间轴回放**、**安全异常**、**访客抓拍**、**屏幕使用统计**四大视图、全局检索（`Ctrl+K`）及极简二值启停控制（「后台记录：已开启/已停止」「开机自动静默启动」与透明系统托盘）。

#### 加密保险箱与隐私安全 / Drop-Box Vault & Privacy Hardening
- 全量屏幕差量帧与防盗镜头照片均在内存中经 **`X25519 + HKDF-SHA256 + AES-256-GCM`** 公钥加密落盘为 `.jenc`，严格零明文图像落盘。
- 两级密码体系：底层长主密钥（`PBKDF2-HMAC-SHA256` $600,000$ 轮 + 持久化跨重启锁定）与日常 4 位快捷 PIN（Windows DPAPI + `PV2` 防篡改失败计数，连错 5 次自动熔断销毁缓存并抓拍）。
- 通过 Windows 原生 Media Foundation 引擎实现零额外依赖彩色镜头抓拍（自动避开红外镜头、检测视频通话占用自动礼让、支持完全自定义静置时长/冷却间隔/锁屏时长与各触发项独立开关）。
- 强制隐私红线受自动化测试保障：零键盘记录、零剪贴板文本读取、零外网通信、敏感窗口自动避让截屏。

#### 性能、稳定性与打包 / Performance, Reliability & Packaging
- 进程轮询改用 PID 差量比对（耗时降低 $34\% \sim 36\%$）；保留扫描改用 `os.scandir` 单遍统计（耗时降低 $41\% \sim 43\%$）；SQLite 强化 `?mode=ro` 只读隔离、`busy_timeout=15000`、`user_version=2`、`auto_vacuum=INCREMENTAL` 与 `wal_checkpoint(TRUNCATE)`。
- 新增自包含图形化安装程序（`PCActivityAudit-Setup.exe`，内置独立 Python 3.14 运行时与 PySide6 6.12.1），强制弹出《安全声明与知情同意》拦截页，随安装包附带 `LICENSE`（GPL-3.0）、`THIRD_PARTY_LICENSES.md`（含 PySide6 LGPL-3.0 声明）与 `SAFETY_AND_LEGAL_NOTICE.md`，并提供干净标准卸载程序。
- 随库提供全量自动化测试集（`tests/`，41 项用例）、零隐私扫描器（`scripts/verify_zero_pii.py`）与无系统 Python 隔离沙箱验证脚本（`scripts/verify_sandbox.py`）。
