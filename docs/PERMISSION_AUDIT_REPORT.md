# Permission Audit Report (`v2.7.3`)

**Project:** BI Antivirus (`D:\BI-Antivirus`)<br>
**Audited Files:** `AndroidManifest.xml`, `PermissionHelper.kt`, `OnboardingScreen.kt`, `SettingsScreen.kt`, `QrScannerScreen.kt`, `PrivacyScreen.kt`, `MainActivity.kt`<br>
**Automated Test Coverage:** `PermissionAuditTest.kt`, `AutoScanPolicyAndUpdateSecurityTest.kt` (**PASS**)

---

## 1. Five-Category Permission Dashboard Audit

| Category | Permission / Access | Purpose & Trigger | Status |
|---|---|---|---|
| **1. Normal / Install-Time** | `INTERNET`, `ACCESS_NETWORK_STATE` | Manual signed threat-intel update check & optional local DNS forwarding | **PASS** |
| **2. Runtime (User-Controlled)** | `POST_NOTIFICATIONS` (Android 13+) | Optional scan & foreground progress alerts; Allow / Not Now; Settings shortcut on permanent denial | **PASS (Unit + Code Verified); Live Dialog PENDING** |
| **2. Runtime (User-Controlled)** | `CAMERA` | Requested ONLY when opening QR Security Scanner; camera starts only on **Start Scanner** tap | **PASS (Unit + Code Verified); Live Dialog PENDING** |
| **3. Special / On-Demand OS Access** | `QUERY_ALL_PACKAGES` | Manifest visibility for user-triggered App Security & Privacy Audit (not a runtime popup) | **PASS** |
| **3. Special / On-Demand OS Access** | SAF (`ACTION_OPEN_DOCUMENT` / `TREE`) | Scoped user-selected file/folder scanning; zero `MANAGE_EXTERNAL_STORAGE` | **PASS** |
| **3. Special / On-Demand OS Access** | `PACKAGE_USAGE_STATS` (Usage Access) | Opens `Settings.ACTION_USAGE_ACCESS_SETTINGS`; verified via `AppOpsManager` | **PASS (Code Verified); Live Settings PENDING** |
| **3. Special / On-Demand OS Access** | `REQUEST_DELETE_PACKAGES` | System uninstall confirmation dialog only when user taps Uninstall | **PASS** |
| **4. Optional Feature Access** | `LocalWebVpnService` (`BIND_VPN_SERVICE`), `ScanForegroundService` (`FOREGROUND_SERVICE_DATA_SYNC`), OEM Shield | Explicit user consent (`VpnService.prepare`), non-exported services, zero auto-scan | **PASS (Unit + Code Verified); Live OS PENDING** |
| **5. Permissions Not Required** | Microphone, Contacts, SMS, Location, Accessibility, `MANAGE_EXTERNAL_STORAGE`, `BOOT_COMPLETED` | Never declared or requested | **PASS (Verified by `PermissionAuditTest`)** |
