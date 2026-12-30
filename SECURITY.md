# 安全策略与漏洞披露 / Security Policy

## 支持版本 / Supported Versions

| 版本 / Version | 安全更新支持 / Supported |
| :--- | :---: |
| `v3.0.x` | 是 / Yes |
| `v2.0.x` | 建议通过 `PCActivityAudit-Upgrade-v3.0.0.exe` 升级至 `v3.0.x` / Upgrade recommended |
| `< v2.0.0` | 否 / No |

---

## 核心安全架构概览 / Security Architecture Overview

1. **非对称公钥落盘加密**
   - 后台采集进程 `PCActivityAuditCollector.exe` 仅持有 $32$ 字节 `X25519` 公钥 `vault_pub.key`，每次采集生成一次性临时密钥对并通过 `HKDF-SHA256` 派生 `AES-256-GCM` 会话密钥，在内存中完成加密后原子写入 `.jenc`。
   - 即使采集进程在运行期间遭遇内存转储，攻击者也无法从中获取解密历史画面的私钥。
2. **双层密钥门禁与锁定清场**
   - 恢复主密钥长度不少于 $12$ 位，经 `PBKDF2-HMAC-SHA256`（$600,000$ 轮）与 `AES-256-GCM` 封装 `X25519` 私钥；连续 $5$ 次验证失败将触发持久化至 SQLite `meta` 的 $60\text{ s}$ 冷却锁定。
   - 日常 4 位快捷 PIN 通过当前用户 Windows DPAPI 封装为 `PV2` 格式，并将失败次数密封在密文块内部防止篡改清零；连续输错 $5$ 次立即销毁快捷缓存并触发抓拍。
   - 触发手动锁定、深度锁定或 $15$ 分钟空闲自动锁定时，主窗口立即递增会话代数、关闭全部子弹窗（含全屏高清放大窗口、检索框与设置框）并清空内存密文缓存与视图状态。
3. **进程间通信、权限隔离与安全卸载**
   - 桌面控制台与后台采集器仅通过本地 Windows 命名管道 `\\.\pipe\PCActivityAuditControl` 通信，管道 DACL 仅授权当前用户 SID 与 `NT AUTHORITY\SYSTEM`，无 TCP/UDP 监听端口。
   - 保管库目录与密钥文件施加受保护 NTFS DACL，写入均采用临时文件加 `os.fsync` 与 `os.replace` 原子替换；`/PURGEVAULT` 卸载路径校验 `.pca_vault_marker` 归属标记并拒绝清理根目录或用户主目录。
4. **自动化隐私与回归门禁**
   - 仓库测试集 [tests/test_hooks_and_privacy.py](tests/test_hooks_and_privacy.py) 与 [tests/test_v3_review_regressions.py](tests/test_v3_review_regressions.py) 对产品代码执行静态与行为约束检查，禁止键盘记录钩子、后台剪贴板文本读取、HTTP 服务模块、外网请求库与硬编码个人路径。

---

## 报告安全漏洞 / Reporting a Vulnerability

若发现本项目的加密实现、权限隔离、数据清理或安装升级流程存在安全漏洞：

- 请勿在公开 Issue 中直接披露可利用细节。
- 请通过本仓库 GitHub 页面的 **Security → Advisories → Report a vulnerability** 提交私密报告，并尽量附带受影响模块、版本号、Windows 版本、最小复现步骤以及潜在影响说明。
- 维护者会在核实后评估、修复并发布带致谢的安全更新版本。

> Please do **not** disclose exploitable security vulnerabilities in public Issues. Use GitHub **Security Advisories (Private Vulnerability Reporting)** on this repository to submit reproducible details privately.
