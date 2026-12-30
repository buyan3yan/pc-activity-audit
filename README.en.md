# PC Activity Audit

[简体中文](README.md) | **English**

PC Activity Audit is a local-only activity auditing and encrypted self-inspection utility for Windows 10 and Windows 11. It uses a two-process design consisting of a low-priority background collector (`PCActivityAuditCollector.exe`) and a native PySide6 desktop console (`PCActivityAudit.exe`). It is designed for PC owners who want a transparent, offline record of workstation unlocks, active window usage, file operations, USB/MTP device attachments, encrypted differential screen frames, and optional webcam snapshots while away from their desk.

> [!CAUTION]
> Read [SAFETY_AND_LEGAL_NOTICE.md](SAFETY_AND_LEGAL_NOTICE.md) and [SECURITY.md](SECURITY.md) before downloading, building, or running this software.
>
> 1. **Authorized devices only**: Install and run this software solely on Windows PCs that you personally own or have explicit prior written authorization and informed consent to audit. Users bear sole legal responsibility for compliance with applicable laws.
> 2. **No stealth or covert behavior**: The installer enforces a mandatory Security Warning and Informed Consent step before writing any files, displays an explicit tray indicator and recording ON/OFF control at runtime, and provides standard uninstallation through Windows Settings.
> 3. **Unsigned release binaries**: Prebuilt installers and upgrade packages on GitHub Releases are unsigned and may trigger Windows SmartScreen or heuristic antivirus warnings. Always verify `SHA256SUMS.txt` or build directly from source.

---

## Privacy and Security Boundaries

Automated static and behavioral checks in [tests/test_hooks_and_privacy.py](tests/test_hooks_and_privacy.py) enforce the following constraints across product code:

1. **No keystroke logging**: No `WH_KEYBOARD`, `WH_KEYBOARD_LL`, `GetAsyncKeyState`, or similar keyboard hooks exist in the codebase. Idle duration is read only via `GetLastInputInfo`.
2. **No background clipboard text reading**: The background clipboard monitor inspects `CF_HDROP` copied file path lists exclusively and never reads `CF_TEXT`, `CF_UNICODETEXT`, or `CF_OEMTEXT`. Clipboard text interaction in the desktop console occurs only on explicit user actions (pasting into password fields or clicking Copy Master Key, which automatically clears the clipboard after $60\text{ s}$ if unchanged).
3. **Strictly offline**: No local HTTP server, web frontend, listening TCP/UDP socket, external network library, or telemetry code is present. Collector-to-console communication uses a local Windows Named Pipe protected by a current-user SID and `SYSTEM` DACL.
4. **In-RAM image encryption before disk write**: The collector only loads the $32$-byte `X25519` public key (`vault_pub.key`). Differential screen frames and camera snapshots are encrypted in RAM (`X25519 + HKDF-SHA256 + AES-256-GCM`) and written atomically as `.jenc` files. Plaintext `.jpg` output is refused until the vault is initialized.
5. **Multi-monitor privacy window skipping**: Before capturing a screen frame, the collector enumerates all visible, non-minimized, non-cloaked top-level windows across all connected monitors (`EnumWindows` + `DWMWA_CLOAKED`). Password managers (KeePass, 1Password, Bitwarden, Enpass) and online banking titles are always skipped. Skipping private/incognito browser windows (`InPrivate`, `Incognito`, `无痕`) is enabled by default and can be toggled in Settings.

---

## Architecture

```mermaid
flowchart LR
    subgraph Collector["Background Collector (PCActivityAuditCollector.exe)"]
        C1["Window, Lock & Power-Broadcast Monitoring"]
        C2["Explorer Folders, Recent Files & CF_HDROP"]
        C3["USB Storage, MTP Devices & File Watcher"]
        C4["Multi-Monitor Privacy Check, Diff Screen & Media Foundation Camera"]
        C5["In-RAM Public-Key Encryption (X25519 + AES-256-GCM)"]
        C1 & C2 & C3 & C4 --> C5
    end

    subgraph Vault["Local Encrypted Vault (NTFS ACL)"]
        V1["audit.db (SQLite WAL)"]
        V2["frames/YYYY-MM-DD/HH/*.jenc"]
        V3["camera/YYYY-MM-DD/*.jenc"]
        V4["vault_pub.key + vault_master.json + PV2 DPAPI"]
    end

    subgraph GUI["Desktop Console (PCActivityAudit.exe · PySide6)"]
        G1["Two-Tier Vault Gate"]
        G2["Replay, Security Alerts, Camera Gallery & Screen Stats"]
        G3["Ctrl+K Search, Custom Retention Settings & System Tray"]
    end

    C5 -- "Ciphertext & Audit Events" --> Vault
    GUI <-- "Local Named Pipe IPC" --> Collector
    Vault -- "Read-Only SQLite & In-RAM Decrypt" --> GUI
```

---

## Key Capabilities

- **Activity, file, and device auditing**: Tracks foreground windows with monotonic timestamps, distinguishes full screen unlocks and sleep wakes from brief secure-desktop flashes, monitors File Explorer folders (`SetWinEventHook` + COM), Windows `Recent` files, `watchdog` folder events, `CF_HDROP` file copies, USB/MTP attachments (`cfgmgr32`), `WM_POWERBROADCAST` S0ix/S3 wakes, and forward-seek Windows `System`/`Security` Event Log sync.
- **Low-overhead differential screen capture and native webcam audit**: Captures frames only on visible screen changes or key events with static-screen sampling backoff. Uses native Windows Media Foundation RGB capture (no OpenCV), skips IR/Windows Hello devices, yields when another app holds the webcam via `ConsentStore`, and exposes hot-reloaded timing/trigger settings.
- **Two-tier cryptographic vault**: Tier-1 Recovery Master Key ($\ge 12$ chars, `PBKDF2-HMAC-SHA256` with $600,000$ iterations + `AES-256-GCM`, reboot-persistent $60\text{ s}$ lockout after 5 failures) and Tier-2 4-digit Quick PIN (`PV2` Windows DPAPI blob with sealed failure counter, 15-minute idle auto-lock, 5-failure wipe and camera capture). Supports Deep Lock and Master-Key verified data purge.
- **Customizable storage retention and capacity guard (v3.0.0)**: Configure retention period ($1\text{–}365$ days, default $7$) and capacity cap ($1\text{–}500\text{ GiB}$, default $20\text{ GiB}$, binary $1024^3$ bytes) live in Settings without restarting. Pruning runs every $5$ minutes (removing expired day folders, expired files inside boundary days, and oldest hourly buckets from $95\%$ down to $88\%$). If disk usage remains over cap or free drive space drops below $2\text{ GiB}$, new image/camera writes pause automatically with a UI warning banner while text audit events continue.
- **Native PySide6 desktop console**: Light and Dark themes, Timeline Replay with `QListView` model/delegate rendering, SQLite keyset pagination, cached static timeline layer, Security Alerts with full SQL KPI counts, Camera Gallery, 24-hour Screen Time Statistics with cross-hour span clipping, and `Ctrl+K` search.

---

## Installation and Upgrade

### Fresh Install

1. Download `PCActivityAudit-Setup-v3.0.0.exe` and `SHA256SUMS.txt` from the GitHub Releases page.
2. Verify the checksum in PowerShell:
   ```powershell
   Get-FileHash .\PCActivityAudit-Setup-v3.0.0.exe -Algorithm SHA256
   ```
3. Run `PCActivityAudit-Setup-v3.0.0.exe`, review and accept the Informed Consent gate, and choose the install path (default `%LOCALAPPDATA%\PCActivityAudit`) and vault path (default `{app}\Vault`).
4. Launch **PC Activity Audit** and initialize your Recovery Master Key (back it up offline; no recovery backdoor exists) and 4-digit Quick PIN.

### Upgrading from v2.0.0

Existing `v2.0.0` users can download the lightweight **`PCActivityAudit-Upgrade-v3.0.0.exe`** (~10 MB) instead of re-downloading the full Qt/Python runtime:

1. Verify `PCActivityAudit-Upgrade-v3.0.0.exe` against `SHA256SUMS.txt`.
2. Run the upgrader. It detects the existing installation, validates the installed runtime, creates a read-only `SHA-256` backup of binaries, `config.json`, and `audit.db`, replaces updated files while preserving your vault and keys, and automatically rolls back on verification failure.
3. The full `PCActivityAudit-Setup-v3.0.0.exe` also supports in-place upgrades if the base runtime is missing or damaged.

---

## Running and Building from Source

Requires Windows 10/11 x64 and Python 3.12+:

```powershell
# 1. Create an isolated virtual environment
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

# 2. Run the automated test suite (isolated temp directories only)
.\.venv\Scripts\python.exe -m pytest -v tests/

# 3. Clean-room build of full installer + lightweight upgrader + SHA256SUMS.txt (requires Inno Setup 6)
D:\_pca_build\venv\Scripts\python.exe packaging\build_installer.py --build-root D:\_pca_build

# 4. Run Zero-PII scan and isolated Windows sandbox verification
D:\_pca_build\venv\Scripts\python.exe scripts\verify_zero_pii.py `
  --stage D:\_pca_build\src --dist dist --inno-stage D:\_pca_build\inno_stage `
  --installer dist\PCActivityAudit-Setup-v3.0.0.exe `
  --upgrader dist\PCActivityAudit-Upgrade-v3.0.0.exe --check-repo .
D:\_pca_build\venv\Scripts\python.exe scripts\verify_sandbox.py `
  --installer dist\PCActivityAudit-Setup-v3.0.0.exe `
  --upgrader dist\PCActivityAudit-Upgrade-v3.0.0.exe
```

---

## Optional: Lock-Screen Failed Password Auditing (Event 4625)

Windows restricts standard users from reading the `Security` Event Log. If you want to log failed lock-screen password attempts (Event `4625`), run the following once in an **Administrator Command Prompt** and sign out or reboot (the app never elevates automatically):

```cmd
powershell -Command "Add-LocalGroupMember -SID S-1-5-32-573 -Member $env:USERNAME"
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
auditpol /set /subcategory:"{0CCE921C-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
```

---

## Uninstallation

Uninstall through **Windows Settings → Apps → Installed apps** or run `unins000.exe` inside the installation directory. Running processes, binaries, shortcuts, and the scheduled task are removed while your encrypted vault is preserved by default. Passing `/PURGEVAULT` removes managed vault files only after verifying the `.pca_vault_marker` ownership file and rejecting root or user-profile directories.

---

## Documentation and License

- v3.0.0 external review audit, fixes, rebuttals, and Windows benchmarks: [docs/REVIEW_RESPONSE_v3.md](docs/REVIEW_RESPONSE_v3.md)
- Earlier architecture review and benchmarks: [REVIEW_REPORT.md](REVIEW_REPORT.md)
- Safety Warning and Legal Notice: [SAFETY_AND_LEGAL_NOTICE.md](SAFETY_AND_LEGAL_NOTICE.md)
- Security Policy: [SECURITY.md](SECURITY.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Licensed under **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)**. Third-party notices including **PySide6-Essentials / Qt 6 (LGPL-3.0)** are listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
