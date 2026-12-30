# PC Activity Audit · Local-Only Windows Security Audit Console

[简体中文](README.md) | **English**

> **100% Local-Only · Pure Native Windows Desktop App (PySide6) · Zero Open Network Ports & Zero Telemetry · Asymmetric Two-Tier Drop-Box Vault · 7-Day / 20 GB Rolling Retention · GNU GPL v3.0**

**PC Activity Audit** is a local-only personal Windows security audit and anti-tamper activity recorder. Built with a decoupled **low-priority headless collector (`PCActivityAuditCollector.exe`) + native PySide6 desktop console (`PCActivityAudit.exe`)** architecture, it helps Windows PC owners verify whether someone accessed their unattended machine, when it was unlocked, which files or external drives were touched, and optionally capture an encrypted webcam snapshot—all strictly offline with minimal resource overhead.

> [!CAUTION]
> **Important Safety Warning & Legal Use Notice (Read Before Use)**
> 1. **Authorized Devices Only**: This software is strictly intended for **Windows PCs that you personally own or have explicit prior written authorization and informed consent to audit**. Unauthorized surveillance, covert monitoring of others, or any violation of applicable privacy laws is strictly prohibited; users bear sole legal responsibility.
> 2. **Transparent Utility, Never Stealth Spyware**: Hard-enforced by automated privacy tests—**ZERO keylogging, ZERO clipboard text/password reading, ZERO network communication or telemetry, ZERO plaintext image files on disk**. The installer enforces a mandatory Security Warning & Informed Consent gate before writing any files, and the desktop app provides a visible tray indicator with simple binary ON/OFF recording controls.
> 3. **Unsigned Installer Notice**: Prebuilt `PCActivityAudit-Setup.exe` assets on GitHub Releases are **unsigned** (no commercial code-signing certificate) and may trigger Windows SmartScreen or heuristic antivirus alerts. Always verify `SHA256SUMS.txt` or build directly from source using `packaging/build_installer.py`.
> 4. Please review **[SAFETY_AND_LEGAL_NOTICE.md](SAFETY_AND_LEGAL_NOTICE.md)** and **[SECURITY.md](SECURITY.md)** in full before installation.

---

## Hard Privacy Invariants (Enforced by Automated Tests)

Every product Python file is continuously audited by [tests/test_hooks_and_privacy.py](tests/test_hooks_and_privacy.py):

1. **Zero Keylogging**: No `WH_KEYBOARD`, `WH_KEYBOARD_LL`, `GetAsyncKeyState`, or raw keystroke capture hooks exist anywhere in the codebase.
2. **Zero Clipboard Text / Password Reading**: Clipboard auditing inspects `CF_HDROP` (copied file path lists) exclusively—never `CF_TEXT`, `CF_UNICODETEXT`, or `CF_OEMTEXT`.
3. **Zero Network Footprint**: No embedded HTTP server, no browser web template, no open TCP/UDP ports, and zero external network/telemetry requests. Collector-to-GUI IPC uses a local Windows Named Pipe protected by a current-user SID + `SYSTEM` DACL.
4. **Zero Plaintext Image Storage**: The background collector only loads the $32$-byte `X25519` public key (`vault_pub.key`). All differential screen frames and webcam snapshots are encrypted strictly in RAM (`X25519 + HKDF-SHA256 + AES-256-GCM`) before atomic `.jenc` writes; before the vault is initialized, plaintext `.jpg` writes are refused.
5. **Privacy-Window Auto-Skip**: Screen capture automatically skips password managers (KeePass, 1Password, Bitwarden, Enpass), private/incognito browser windows, and online banking titles.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Collector["Background Collector (PCActivityAuditCollector.exe · BelowNormal)"]
        C1["Window / Lock / Sleep / Process Timeline"]
        C2["SetWinEventHook Folders + Recent Files + CF_HDROP"]
        C3["USB Storage / MTP Phone + Dynamic Drive Watcher"]
        C4["Dual-Screen Diff Capture + Native Media Foundation Camera"]
        C5["In-RAM Public-Key Encryption (X25519 + AES-256-GCM)"]
        C1 & C2 & C3 & C4 --> C5
    end

    subgraph Vault["Protected Local Vault (Protected NTFS ACL · 7 Days / 20 GB)"]
        V1["audit.db (SQLite WAL · user_version=2)"]
        V2["frames/YYYY-MM-DD/HH/*.jenc"]
        V3["camera/YYYY-MM-DD/*.jenc"]
        V4["vault_pub.key + vault_master.json + PV2 DPAPI PIN"]
    end

    subgraph GUI["Native Desktop Console (PCActivityAudit.exe · PySide6)"]
        G1["Two-Tier Vault Gate (Master Key / 4-Digit PIN)"]
        G2["Timeline Replay · Alerts · Visitor Camera · Screen Stats"]
        G3["Ctrl+K Global Search · Binary ON/OFF & Autostart · System Tray"]
    end

    C5 -- "Ciphertext & Events Only" --> Vault
    GUI <-- "Local Named Pipe IPC (User-SID DACL)" --> Collector
    Vault -- "?mode=ro + In-RAM QPixmap Decrypt" --> GUI
```

---

## Key Features

- **Comprehensive Local Activity Auditing (Zero Keylogging)**:
  - 1-second foreground window & active-time tracking, screen lock/unlock vs. short UAC distinction, sleep/hibernate wake detection, process launch diffing, and native `win32evtlog` System/Security event synchronization.
  - Millisecond File Explorer folder navigation (`SetWinEventHook` + COM), Windows `Recent` read-only file-open auditing, `watchdog` monitoring on user Desktop/Documents/Downloads and dynamically mounted USB drives, `CF_HDROP` file-copy auditing, and `cfgmgr32` USB/MTP phone plug/unplug alerts.
- **Low-Overhead Dual-Screen Recorder & Native Anti-Tamper Webcam**:
  - Differential screen capture pauses automatically during idle and lock states (`~50 MB` resident RAM, `BelowNormal` priority).
  - Zero-dependency Windows Media Foundation RGB webcam capture (no OpenCV required; automatically skips IR/Windows Hello cameras, yields politely if another app is using the webcam via Windows `ConsentStore`, and releases hardware in `< 1 s`).
  - **Fully Customizable Timing & Per-Trigger Switches** (hot-reloaded with zero restart): inactivity resume threshold ($0.5 \sim 240$ min), anti-spam cooldown ($10 \sim 3600$ s), minimum lock duration ($0 \sim 3600$ s), and independent toggles for idle resume, unlock/wake, USB/MTP plug-in, and 5-wrong-PIN fuse.
- **Two-Tier Cryptographic Drop-Box Vault & Emergency Purge**:
  - **Tier 1 · Long Master Key ($\ge 12$ chars)**: `PBKDF2-HMAC-SHA256` ($600,000$ iterations) + `AES-256-GCM` protects the `X25519` private key; 5 failed attempts enforce a reboot-persistent $60\text{ s}$ lockout in SQLite `meta`.
  - **Tier 2 · 4-Digit Quick PIN (`PV2` + Windows DPAPI)**: Fast daily unlock with 15-minute auto-relock; tamper-resistant fail counter sealed inside the DPAPI blob—5 consecutive wrong PINs wipe the DPAPI cache and snap a webcam photo.
  - **Deep Lock & Master-Key Emergency Purge**: Instantly revoke quick PIN cache for travel/absence, or verify Master Key to physically delete all `.jenc` files, `VACUUM` SQLite, and wipe the mirror log.
- **Minimalist Native Desktop UI (Apple macOS Aesthetic)**:
  - Light mode default with 1-click Dark mode toggle, Timeline Replay ($1\times \sim 10\times$ with anomaly jump), 7-Day Security Alerts, Visitor Camera Gallery (1-click jump to exact screen replay timestamp), 24-Hour Screen Time Stats, `Ctrl+K` global search, and simple binary ON/OFF recording & logon auto-start switches.

---

## Installation & Quick Start

### Option 1: Self-Contained Windows Installer (Recommended, No Python Required)

1. Download **`PCActivityAudit-Setup.exe`** and **`SHA256SUMS.txt`** from the latest `v2.0.0` GitHub Release.
2. **Verify SHA-256 checksum** in PowerShell before running:
   ```powershell
   Get-FileHash .\PCActivityAudit-Setup.exe -Algorithm SHA256
   ```
3. Run `PCActivityAudit-Setup.exe`:
   - Because the open-source installer is unsigned, Windows SmartScreen may show an unknown publisher prompt. After verifying `SHA256SUMS.txt`, click **More info → Run anyway** (or build directly from source below).
   - Review and explicitly accept the mandatory **Security Warning & Informed Consent** page; declining exits cleanly with zero files written.
   - Choose your installation folder (default `%LOCALAPPDATA%\PCActivityAudit`), Vault data folder (default `{app}\Vault`), and whether to enable silent logon auto-start.
4. Launch **PC Activity Audit** from the Start Menu and initialize your **Tier-1 Master Key** (back it up offline—there is zero recovery backdoor) and **4-digit Quick PIN**.

### Option 2: Run or Build from Source (Windows 10/11 x64, Python 3.12+)

```powershell
# 1. Create an isolated virtual environment
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# 2. Run the full 41-test automated verification suite (strictly isolated in tmp_path)
.\.venv\Scripts\python.exe -m pytest -v tests/

# 3. Clean-room installer build (requires Inno Setup 6; use a neutral build root to avoid user paths in .pyc)
D:\_pca_build\venv\Scripts\python.exe packaging\build_installer.py --build-root D:\_pca_build

# 4. Run repository + binary Zero-PII verification and isolated sandbox install/uninstall check
D:\_pca_build\venv\Scripts\python.exe scripts\verify_zero_pii.py `
  --stage D:\_pca_build\src --dist dist --inno-stage D:\_pca_build\inno_stage `
  --installer dist\PCActivityAudit-Setup.exe --check-repo .
D:\_pca_build\venv\Scripts\python.exe scripts\verify_sandbox.py --installer dist\PCActivityAudit-Setup.exe
```

---

## Optional: Enable Lock-Screen Failed Password Auditing (Event 4625)

Windows restricts standard users from reading the `Security` Event Log by default. To audit failed lock-screen password attempts (Event `4625`), the device owner may optionally run once in an **Administrator Command Prompt** and sign out/reboot:

```cmd
powershell -Command "Add-LocalGroupMember -SID S-1-5-32-573 -Member $env:USERNAME"
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /set /subcategory:"{0CCE921C-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
```

---

## Uninstallation

Uninstall via **Windows Settings → Apps → Installed apps** or run `unins000.exe` in the install directory. The uninstaller stops running processes and removes binaries, `_internal\`, shortcuts, and the scheduled task while preserving your encrypted Vault by default (pass `/PURGEVAULT` to also remove the Vault directory).

---

## Documentation, Benchmarks & License

- Architecture review & empirical before/after benchmarks: [REVIEW_REPORT.md](REVIEW_REPORT.md)
- Safety Warning & Legal Notice: [SAFETY_AND_LEGAL_NOTICE.md](SAFETY_AND_LEGAL_NOTICE.md)
- Security Policy & Vulnerability Reporting: [SECURITY.md](SECURITY.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)
- Licensed under the **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)**. Third-party dependencies—including dynamically linked **PySide6-Essentials / Qt 6 (LGPL-3.0)**—are documented in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
