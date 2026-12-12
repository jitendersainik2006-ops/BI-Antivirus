# Cross-Device Compatibility Report (`v2.7.3`)

**Project:** BI Antivirus (`D:\BI-Antivirus`)

---

## 1. Android Compatibility Matrix
- **Target / Min / Compile SDK:** `minSdk = 26` (Android 8.0), `targetSdk = 34` (Android 14), `compileSdk = 34`.
- **Android 13+ (`API 33+`) vs `< 33`:** `POST_NOTIFICATIONS` runtime prompt shown only on `API 33+`; returns `NOT_REQUIRED` on `API < 33` (**PASS — Unit Tested**).
- **Camera Hardware Optional:** `<uses-feature android:name="android.hardware.camera.any" android:required="false" />` allows installation on tablets/devices without cameras; `QrScannerScreen` catches camera initialization errors gracefully (**PASS — Code Verified**).
- **SAF Scoped Storage:** Works across Android 8–14 without `MANAGE_EXTERNAL_STORAGE` (**PASS**).
- **OEM Battery Killers:** `OEMShieldScreen` honestly displays OEM-specific status and guidance (**PASS**).
- **Multi-Manufacturer / Live API Matrix:** **PENDING** physical devices / emulators.

---

## 2. Windows Compatibility Matrix
- **Standard User & Read-Only `Program Files`:** Runtime logs, quarantine, and data fall back safely to writable user locations (`%LocalAppData%` / `D:` runtime configuration) (**PASS**).
- **Administrator & Standard User Vulnerability Scan:** Read-only system checks verified in prior Windows acceptance; no silent Defender/boot changes (**PASS**).
- **Python Missing / Launcher Fallback:** `Launch_BIAntivirus.bat` & `Launch_BIAntivirus.vbs` handle launcher resolution (**PASS**).
- **Windows 10/11 Multi-Machine Field Matrix:** Verified on current Windows host; broader multi-PC field matrix **PENDING** user deployment.
