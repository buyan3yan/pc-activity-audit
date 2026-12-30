# 第三方开源组件许可声明 / Third-Party Licenses

**PC Activity Audit** 本身遵循 **GNU General Public License v3.0 (GPL-3.0)** 开源发布（完整协议见仓库根目录 [LICENSE](LICENSE)）。

随独立自包含安装包（`PCActivityAudit-Setup.exe`）一并分发的运行时环境与第三方组件均受各自原始开源协议约束。依据 **GNU GPL v3.0** 与 **Qt / PySide6 LGPL-3.0** 协议要求，本文件列明全部依赖组件及其许可条款。

---

## 1. Qt / PySide6 动态链接合规说明（LGPL-3.0）

- 本项目的原生桌面控制台基于 **Qt for Python (`PySide6-Essentials` / `shiboken6`)** 构建，上述组件采用 **GNU Lesser General Public License v3.0 (LGPL-3.0)** 授权。
- 独立安装包采用 PyInstaller `--onedir` 架构分发，Qt 与 PySide6 的共享库（`.dll` / `.pyd`）均完整保留在安装目录下的 `_internal\PySide6\` 与 `_internal\shiboken6\` 中，**未做静态链接**，用户可按 LGPL-3.0 条款自行替换兼容版本的 Qt / PySide6 动态库。
- Qt / PySide6 对应源码可从 Qt 官方仓库获取：<https://code.qt.io/cgit/pyside/pyside-setup.git/> 与 <https://download.qt.io/official_releases/qt/>。

---

## 2. 运行时与构建依赖清单

| 组件名称 | 版本 | 开源许可证 | 官方项目地址 |
| :--- | :---: | :--- | :--- |
| **Python Runtime** | `3.14.7` | PSF License Version 2 (`PSF-2.0`) | <https://www.python.org/> |
| **PySide6-Essentials / shiboken6 (Qt 6)** | `6.12.1` | `LGPL-3.0-only` / `GPL-2.0-only` / `GPL-3.0-only` | <https://wiki.qt.io/Qt_for_Python> |
| **cryptography** | `51.0.1` | `Apache-2.0` OR `BSD-3-Clause` | <https://cryptography.io/> |
| **Pillow** | `13.0.0` | `MIT-CMU` (Historical Permission Notice and Disclaimer) | <https://python-pillow.org/> |
| **psutil** | `7.2.2` | `BSD-3-Clause` | <https://github.com/giampaolo/psutil> |
| **pywin32** | `312` | `PSF-2.0` | <https://github.com/mhammond/pywin32> |
| **watchdog** | `7.1.1` | `Apache-2.0` | <https://github.com/gorakhargosh/watchdog> |
| **PyInstaller**（构建打包工具） | `6.22.3` | `GPL-2.0-or-later` with Bootloader Exception | <https://pyinstaller.org/> |
| **Inno Setup 6**（安装向导封装工具） | `6.x` | Inno Setup License (Modified BSD-style) | <https://jrsoftware.org/isinfo.php> |
| **pytest**（仅测试阶段，不打入安装包） | `9.2.0` | `MIT` | <https://docs.pytest.org/> |

---

## 3. 完整许可文本查阅

在已安装目录的 `_internal\` 对应 `*.dist-info/licenses/` 子目录中保留了上游软件包随附的原始 `LICENSE` 声明文件；关于本项目的 GPL-3.0 协议全文，请参阅 [LICENSE](LICENSE)。
