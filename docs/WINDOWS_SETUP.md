# BI Antivirus Enterprise v2.7.3 — Windows Setup, User & Verification Guide

**Black Intel Cyber Defense Platform**  
**Canonical Location:** `D:\BI-Antivirus`  
**Version:** v2.7.3 (Python 3.10–3.13 / Windows 10 & 11)

---

## 1. System Requirements & Prerequisites

| Requirement | Specification |
| :--- | :--- |
| **Operating System** | Windows 10 (64-bit) or Windows 11 (64-bit) |
| **Processor Architecture** | x64 (AMD64 / Intel 64) |
| **Python Runtime** | Python 3.10, 3.11, or 3.12 (64-bit) |
| **External Dependencies** | `psutil>=5.9.0` (standard library `tkinter`, `sqlite3`, `ctypes`, `winreg` used for core) |
| **Disk Space** | 250 MB free space on `D:` drive |
| **User Privileges** | Standard User for scanning/vault; Administrator for Host Firewall injection & WinRE `reagentc` |

---

## 2. Windows Installation & Launch

1. **Portable Package:** Extract `BI_Antivirus_Windows_v2.7.3_Portable.zip` to a folder you control.
2. **Environment Setup:** Run `setup_windows.bat` to verify Python 3.12, install `psutil`, and initialize `D:`-drive SQLite databases (`signatures.db`, `history.db`, `quarantine.db`).
3. **Launchers:**
   - **Desktop GUI:** Double-click `Launch_BIAntivirus.vbs` (or run `run_gui.bat` / `python main.py`).
   - **CLI Mode:** Run `run_cli.bat` or `python main.py <command>`.
   - **Safe Mode / Console:** `Launch_BIAntivirus.bat`.

---

## 3. Windows Security Features (v2.7.3)

1. **Quick Scan:** Scans critical user hotspots (Downloads, Desktop, Startup folders, User/System Temp, and test fixtures).
2. **System Scan (`scan_full`):** Safely enumerates accessible fixed local drives (`DRIVE_FIXED`), user libraries, `ProgramData` startup, and `Windows\Temp`, reporting inaccessible/protected files honestly without silent skipping.
3. **Custom Scan:** Scans any user-selected file, folder, or drive with path validation and instant cancellation (`Stop Scan`).
4. **Vulnerability Scan:** Read-only Windows security posture audit (`VulnerabilityAuditor`) checking UAC (`EnableLUA`), SMBv1, RDP/NLA, and Windows Defender Firewall profiles, accessible directly in **Scan Center -> Vulnerability Scan** and `python main.py vulnerability`.
5. **Scheduled Scan:** Automated background `ScanScheduler` supporting **Daily**, **Weekly**, and **Monthly** schedules with missed-schedule catch-up and duplicate-execution prevention.
6. **Right-Click Explorer Scan:** Safe user-scoped (`HKCU\Software\Classes\*\shell\BIAntivirusScan` and `Directory\shell\BIAntivirusScan`) context menu integration configurable in **Settings -> General & Protection**. Validates target paths before launching a single-target scan (`main.py --scan-path "%1"`).
7. **Rescue Environment:** Inspects Windows Recovery Environment (`reagentc /info`), lists removable USB drives, and prepares an explicit-confirmation offline rescue bundle (`Run_Offline_Rescue_Scan.bat` + `signatures.db` + `README_RESCUE.txt`) for Safe Mode / WinRE command-line scanning.

---

## 4. Free vs. Premium Membership & Activation

| Capability | Free Edition | Premium Edition |
| :--- | :--- | :--- |
| **On-Demand Scan Quota** | 5 scans / day (midnight reset) | Unlimited |
| **Quick, System & Custom Scan** | Included (within daily quota) | Included (unlimited) |
| **Deep Scan (PE & Ransomware Heuristics)** | Locked | Unlocked |
| **Encrypted Quarantine & Vulnerability Audit** | Included | Included |

- **Cryptographic Activation:** Only RSA-2048 signed `BI-LIC-V2.<payload>.<signature>` tokens are accepted. Unsigned legacy `BI-PREM-*` / `BI-ENTP-*` keys are strictly rejected.
- **Subscription Lifecycle:** Activation dates (`activated_at`), expiry dates (`expires_at`), remaining duration, automatic runtime expiry/downgrade, and full **Membership History** are tracked in `data/license_entitlement.json`.
- **Payment Verification:** Online receipt verification (`PaymentVerificationClient`) requires an HTTPS `BI_PAYMENT_VERIFY_URL` backend; in offline builds it remains in a clearly labelled `INTEGRATION_READY` state and never unlocks Premium on a client-side button click.

---

## 5. Capabilities, Limitations & Troubleshooting

- **User-Mode vs. Kernel Minifilter:** BI Antivirus operates in Windows user space (no WHQL/EV-signed kernel minifilter driver). Locked OS files are counted and reported as inaccessible rather than falsely marked clean.
- **Rescue Environment Limitations:** The offline rescue bundle runs in Windows Safe Mode or WinRE Command Prompt (where Python 3.10+ is available). It does **not** alter BCD boot configuration, partition tables, or perform pre-boot UEFI/firmware rootkit removal.
- **WinRE Elevation:** Querying `reagentc /info` without Administrator rights reports `REQUIRES_ELEVATION` honestly.
- **Troubleshooting:** If the GUI fails to start, run `Launch_BIAntivirus.bat` or check `logs/bi_security.log` on `D:`.

---

## 6. Build & Automated Testing

- **Run Full Windows Test Suite (358 tests; see current report for environment-dependent registry checks):**
  ```powershell
  cd "D:\BI-Antivirus"
  python run_tests.py
  ```
- **Build Portable ZIP Package:**
  ```powershell
  python scripts/build_final_release_zip.py
  ```
  Outputs to `release/BI_Antivirus_Windows_v2.7.3_Portable.zip`.
- **Installer (`installer_script.iss`):** Requires Inno Setup 6 (`ISCC.exe`) if compiling a new `.exe` setup binary.
