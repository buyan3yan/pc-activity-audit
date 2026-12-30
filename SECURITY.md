# 安全策略与漏洞披露 / Security Policy

## 支持版本 / Supported Versions

| 版本 / Version | 安全更新支持 / Supported |
| :--- | :---: |
| `v2.0.x`（纯原生桌面版 / Native PySide6） | 是 / Yes |
| `< v2.0.0`（历史内部原型 / Legacy prototypes） | 否 / No |

---

## 核心安全架构概览 / Security Architecture Overview

1. **非对称投币箱落盘加密（Drop-Box Vault）**
   - 后台采集进程（`PCActivityAuditCollector.exe`）仅持有 $32$ 字节 `X25519` 公钥（`vault_pub.key`），每次抓帧生成一次性临时密钥对并通过 `HKDF-SHA256` 派生 `AES-256-GCM` 会话密钥，在内存中完成加密后以原子写入方式落盘为 `.jenc`。
   - 即使采集进程在运行期间遭遇内存转储，攻击者也无法从采集进程中获取解密历史画面的私钥。
2. **两级密钥门禁与防篡改熔断**
   - **一级长主密钥（$\ge 12$ 位）**：经 `PBKDF2-HMAC-SHA256`（$600,000$ 轮）+ `AES-256-GCM` 封装 `X25519` 私钥；连续 $5$ 次错误触发持久化至 SQLite `meta` 的 $60\text{ s}$ 冷却锁定（跨重启有效）。
   - **二级 4 位快捷 PIN（`PV2` + Windows DPAPI）**：采用用户级 Windows DPAPI 保护 `vault_pin_cache.bin`，并将失败次数密封在密文块内部（`PV2` 格式），阻止篡改明文计数绕过限制；连续输错 $5$ 次立即销毁快捷缓存并触发防盗抓拍。
3. **进程间通信与文件系统权限隔离**
   - 桌面控制台与后台采集器仅通过本地 Windows 命名管道（`\\.\pipe\PCActivityAuditControl`）通信，管道 DACL 仅授权当前用户 SID 与 `NT AUTHORITY\SYSTEM`，完全无 TCP/UDP 监听端口。
   - 保管库目录与密钥文件施加受保护 NTFS DACL（`PROTECTED_DACL_SECURITY_INFORMATION`），并采用 `temp + os.fsync + os.replace` 保障原子更新。
4. **可审计的隐私红线**
   - 仓库内 [tests/test_hooks_and_privacy.py](tests/test_hooks_and_privacy.py) 对全部产品代码执行 AST 与正则门禁，强制禁止键盘记录钩子、剪贴板文本读取、HTTP 服务器模块、外网请求库与硬编码个人路径。

---

## 报告安全漏洞 / Reporting a Vulnerability

如果你发现本项目的加密实现、权限隔离（ACL / Named Pipe DACL）、数据迁移或安装/卸载流程存在安全漏洞：

- **请勿在公开 Issue 中直接贴出可利用细节**。
- 请通过本仓库 GitHub 页面的 **Security → Advisories → Report a vulnerability** 提交私密漏洞报告，并尽量附带：
  1. 受影响的模块、版本号与 Windows 版本；
  2. 清晰的重现步骤或最小概念验证（PoC）；
  3. 潜在安全影响与修复建议（如有）。
- 维护者会在核实后尽快评估、修复并发布带致谢的安全更新版本。

> Please do **not** disclose exploitable security vulnerabilities in public Issues. Use GitHub **Security Advisories (Private Vulnerability Reporting)** on this repository to submit reproducible details privately.
