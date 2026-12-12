# Optional Features Implementation Report (`v2.7.3`)

**Project:** BI Antivirus (`D:\BI-Antivirus`)

---

## 1. Summary of Optional Features

| Feature | Implementation | Consent & Privacy Model | Status |
|---|---|---|---|
| **A. Usage Access (`PACKAGE_USAGE_STATS`)** | `UsageAccessManager.kt` + `PrivacyScreen.kt` + `PermissionHelper.kt` | Opens `Settings.ACTION_USAGE_ACCESS_SETTINGS`; verifies via `AppOpsManager`; queries 24h aggregate foreground time only when user taps **Analyze App Activity**; never uploads data | **PASS (Compiled + Code Verified); Live OS Settings PENDING** |
| **B. Local VPN Web Protection (`VpnService`)** | `LocalWebVpnService.kt` + `DnsPacketCodec.kt` + `WebShieldScreen.kt` | Uses `VpnService.prepare(context)` consent; routes only virtual DNS `10.0.0.2/32`; blocks malicious/phishing domains with `NXDOMAIN` locally; forwards safe DNS via `protect()`ed UDP socket; zero password/content capture; explicit **Disconnect VPN** | **PASS (Unit Tested `DnsPacketCodecTest` + Compiled); Live TUN PENDING** |
| **C. Foreground Scan Service (`FOREGROUND_SERVICE_DATA_SYNC`)** | `ScanForegroundService.kt` + `MainActivity.kt` | Starts only when a user-initiated scan starts and notifications are allowed; displays live % progress + **Cancel Scan** action; calls `stopSelf()` immediately on finish or cancel | **PASS (Compiled + Manifest Audited); Live Notification PENDING** |
| **D. Advanced File Access (SAF)** | `OpenDocument` / `OpenDocumentTree` in `MainActivity.kt` | `MANAGE_EXTERNAL_STORAGE` is **NOT** declared or requested; SAF covers user-selected file & folder scanning in compliance with Google Play policy | **PASS** |
| **E. Optional OEM Shield** | `OEMBackgroundManager.kt` + `OEMShieldScreen.kt` | Displays honest supported/unsupported status per device OEM | **PASS** |
