# BI Antivirus v1.2.0 — Windows Installation Guide

## System Requirements
- **OS:** Windows 10 or Windows 11 (64-bit)
- **Runtime:** Python 3.10 – 3.12 (with Tkinter included in standard Windows Python installer)
- **Disk Space:** ~50 MB for application and signature database

---

## Option 1: Windows Installer (`BI_Antivirus_Windows_v1.2.0_Setup.exe`) — Recommended

1. Download **`BI_Antivirus_Windows_v1.2.0_Setup.exe`** from the **Windows Downloads** section of the v1.2.0 GitHub Release.
2. Verify the SHA-256 checksum in PowerShell:
   ```powershell
   (Get-FileHash -Path "BI_Antivirus_Windows_v1.2.0_Setup.exe" -Algorithm SHA256).Hash
   ```
3. Double-click `BI_Antivirus_Windows_v1.2.0_Setup.exe` and follow the setup wizard:
   - Checks Python 3.10+ availability.
   - Installs BI Antivirus cleanly and creates Desktop and Start Menu shortcuts.
4. **Upgrading:** Run the new installer over an existing installation. Your settings (`settings.json`), signature database (`signatures.db`), license data, and encrypted Quarantine Vault are preserved automatically.
5. **Uninstalling:** Open **Windows Settings → Apps → Installed apps → BI Antivirus Enterprise → Uninstall** (or run the Start Menu uninstaller).

---

## Option 2: Portable Package (`BI_Antivirus_Windows_v1.2.0_Portable.zip`)

1. Download **`BI_Antivirus_Windows_v1.2.0_Portable.zip`** from the **Windows Downloads** section.
2. Extract the ZIP to a dedicated folder (for example, `D:\BI-Antivirus-Portable`).
3. Install Python dependencies (if not already installed):
   ```powershell
   pip install -r requirements.txt
   ```
4. Launch the application:
   - Double-click **`Launch_BIAntivirus.vbs`** (quiet desktop launch) or **`Launch_BIAntivirus.bat`** (console launch), or run:
     ```powershell
     python main.py
     ```

---

## Default Safe Behavior
- **No automatic scan on startup.**
- **Scheduled Scan is OFF by default** until you enable and configure a daily, weekly, or monthly schedule in **Settings**.
- **Centralized Backend Updates** run in `UNCONFIGURED` (local/offline) mode until you configure an HTTPS backend URL and trusted Ed25519 public key in **Settings → Definitions & Updates**.
