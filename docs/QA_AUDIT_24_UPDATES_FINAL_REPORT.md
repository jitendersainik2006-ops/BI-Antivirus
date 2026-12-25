# BI Antivirus Android v2.7.8 — Final Desktop & Emulator QA Completion Report

**Date:** 2026-12-25  
**Project:** `D:\BI-Antivirus` (`com.biantivirus.security`)  
**Baseline:** `main` @ `571c6ca` (`v2.7.7`, `versionCode = 22`)  
**Candidate Build:** `v2.7.8` (`versionCode = 23`, local-only — NOT committed/pushed/tagged/published)

---

## 1. Verification Tiers & Executive Totals

- **Desktop Verified (Unit + Lint + Build):**
  - `gradle testDebugUnitTest --no-daemon`: **156 / 156 passed** (`0` failures, `0` errors, `0` skipped)
  - `gradle lintDebug --no-daemon`: **Passed** (`0` fatal errors)
  - `gradle assembleDebug assembleRelease --no-daemon`: **Passed**
- **Emulator Verified (Android 14 API 34 `bi717_api34`):**
  - `gradle connectedDebugAndroidTest --no-daemon`: **10 / 10 passed** (`0` failures, `0` skipped)
  - 227-APK Full Emulator Scan (`QA24_FULL100`): `TotalApps=227 | Verified=224 | ColdMs=26457 | WarmMs=5896` (warm scan under 6s for 227 APKs!)
  - Cold vs. Warm User App Scan (`QA24_PERF`): `Scanned=4 | ColdMs=10188 | WarmMs=571`
  - 95-App Cache Benchmark & Invalidation (`QA24_CACHE95`): `writeMs=1005 | warmReadMs=38`, plus invalidation verified on `versionCode`, `lastUpdateTime`, `apkSha256`, and `signingCertSha256` changes
  - `v2.7.7` → `v2.7.8` `adb install -r` in-place upgrade succeeded (`versionCode=23`, `versionName=2.7.8`)
  - Real SQLite v1→v2 migration preserved legacy `scan_history` rows; `clearHistory()` left `TrustedAppsStore` intact
  - Real Android `Intent` resolution verified for `ACTION_APPLICATION_DETAILS_SETTINGS` (`Manage Permissions`) and `ACTION_WIRELESS_SETTINGS` (`Private DNS`)
- **Physical-Device Pending:**
  - Real-phone Play Store `com.android.vending` metadata for GPay/Kotak811/Amazon/Spotify, OEM preloads, 90+ real installed apps timing, and live SIM/Wi-Fi SSID/band & Private DNS navigation (user will install and test independently).

---

## 2. Sourced Indian Telecom DNS Resolver Registry (`UPD-21`)

All entries in `WifiSecurityAuditor.TELECOM_DNS_REGISTRY` are **specific documented recursive resolver IPs only** (no broad ASNs or `/32` subscriber pools; `100.64.0.0/10` CGNAT and unverified external IPs remain `CAUTION` on cellular / `WARNING` on Wi-Fi):

| Carrier | Exact IP(s) | Type | Source Attribution | Evidence Date |
|---|---|---|---|---|
| **Reliance Jio (AS55836)** | `49.45.43.42`, `49.45.43.43` | Recursive DNS IPs | `dnsinspect.com` (Jio AS55836 nameservers) | `2026-12-25` |
| **Bharti Airtel (AS24560/AS45609)** | `59.144.127.17`, `59.144.144.45`, `59.144.144.46`, `59.144.127.117`, `202.56.215.6`, `59.144.144.100`, `2401:4900:50:9::290`, `2401:4900:50:9::280`, `2401:4900:50:9::45`, `2401:4900:50:9::38`, `2404:a800:0:14::1:1010`, `2404:a800:0:14::1:1011` | Regional Fiber/4G Recursive DNS IPs | `broadband.forum` regional Airtel DHCP/DHCPv6 DNS logs | `2026-12-25` |
| **BSNL (AS9829)** | `61.1.1.1`, `61.0.1.1`, `61.0.2.2`, `61.0.3.3`, `218.248.112.49` | Zonal Recursive DNS IPs | BSNL pan-India & zonal DNS documentation | `2026-12-25` |
| **Vodafone Idea / Vi (AS55410/AS45271)** | `182.19.95.34`, `182.19.95.98`, `122.15.192.21` | Regional Recursive DNS IPs | `dnschecker.org` (`mumvfdns.vodafone.ind.in`), `publicdnsserver.com`, `dnsspy.io` | `2026-12-25` |

---

## 3. 24-Row Evidence Matrix (`UPD-01` to `UPD-24`)

| ID | Requirement | Source files | Test name | Test result | Verification tier | Status |
|---|---|---|---|---|---|---|
| **UPD-01** | `VERIFIED / SAFE` without package-name-only trust | `TrustedCertificateAllowlist.kt`, `AppScannerEngine.kt` | `Qa24UpdatesTest.UPD-01*`, `QaRemediationTest.qa01_*` | **156/156 unit PASS** | Desktop verified; real Play Store APKs pending phone | **PARTIAL** |
| **UPD-02** | Repeat scan cache + 4-worker pool + Quick Scan DEX skip | `ScanHistoryDatabase.kt`, `AppScannerEngine.kt` | `Qa24InstrumentationTest.ninetyFiveSimulatedAppCachePerformanceAndInvalidation`, `realEmulatorColdVsWarmAppScanPerformance` | **PASS** (`95-app warmReadMs=56`, emulator `ColdMs=10410 -> WarmMs=560`) | Desktop + Emulator verified; 90+ real phone apps pending | **PARTIAL** |
| **UPD-03** | Live progress, ETA & Stop Scan cancellation | `AppScannerEngine.kt`, `ScannerScreen.kt`, `MainActivity.kt` | `Qa24UpdatesTest.UPD-03*` | **PASS** | Desktop verified | **PASS** |
| **UPD-04** | Pin threats at top + filter pills | `ScannerScreen.kt` | `Qa24UpdatesTest.UPD-04*`, `Qa24InstrumentationTest.scannerScreenFiltersAndExpandedStickyIdentity` | **PASS** | Desktop + Emulator verified | **PASS** |
| **UPD-05** | Direct `Uninstall` CTA for confirmed/debug sideloads | `AppScannerEngine.kt`, `ScannerScreen.kt`, `MainActivity.kt` | `QaRemediationTest.qa04_*`, `Qa24InstrumentationTest.scannerScreenFiltersAndExpandedStickyIdentity` | **PASS** | Desktop + Emulator verified | **PASS** |
| **UPD-06** | Dynamic confidence & accurate threat naming | `AppScannerEngine.kt` | `Qa24UpdatesTest.UPD-01 and UPD-06*`, `QaRemediationTest.qa02_*` | **PASS** | Desktop verified | **PASS** |
| **UPD-07** | Consistent severity colors | `ScannerScreen.kt`, `WifiSecurityScreen.kt` | `Qa24UpdatesTest.UPD-04 and UPD-07*`, `UPD-21 and UPD-23*` | **PASS** | Desktop + Emulator verified | **PASS** |
| **UPD-08** | Remove orphaned Technical Details toggle | `ScannerScreen.kt` | `Qa24InstrumentationTest.scannerScreenFiltersAndExpandedStickyIdentity` | **PASS** | Desktop + Emulator verified | **PASS** |
| **UPD-09** | Collapsible header & sticky app identity | `ScannerScreen.kt` | `Qa24InstrumentationTest.scannerScreenFiltersAndExpandedStickyIdentity` | **PASS** | Emulator Compose UI verified | **PASS** |
| **UPD-10** | Trust App + Report FP + Revoke Trust + cache invalidation | `TrustedAppsStore.kt`, `ScanHistoryDatabase.kt`, `ScannerScreen.kt`, `MainActivity.kt` | `QaRemediationTest.qa07_*`, `Qa24InstrumentationTest.dbMigrationV1ToV2PreservesHistoryAndIsolatedClearHistory` | **PASS** | Desktop + Emulator verified | **PASS** |
| **UPD-11** | System & OEM partition verification | `AppScannerEngine.kt` | `Qa24UpdatesTest.UPD-11*` (both partition + `FLAG_UPDATED_SYSTEM_APP` OEM fixture) | **PASS** | Desktop verified; real OEM phone pending | **PARTIAL** |
| **UPD-12** | Signed allowlist update validation (`SHA256withECDSA`) | `TrustedCertificateAllowlist.kt`, `ThreatIntelSyncManager.kt` | `Qa24UpdatesTest.UPD-12*` | **PASS** | Desktop verified | **PASS** |
| **UPD-13** | Calibrated Privacy Health Score | `PrivacyAuditor.kt` | `Qa24UpdatesTest.UPD-13*` (WhatsApp Business, Truecaller, background loc/SMS, ungranted flags), `PrivacyAuditorTest` | **PASS** | Desktop verified; real phone mix pending | **PARTIAL** |
| **UPD-14** | `Manage Permissions` Android App Settings Intent | `PrivacyScreen.kt`, `PermissionHelper.kt`, `MainActivity.kt` | `Qa24InstrumentationTest.managePermissionsAndPrivateDnsAndroidIntentsResolve`, `privacyScreenFiltersAndManagePermissions` | **PASS** | Emulator Android Intent & Compose UI verified; physical phone nav pending | **PARTIAL** |
| **UPD-15** | Scrollable Privacy summary cards & app list | `PrivacyScreen.kt` | `Qa24InstrumentationTest.privacyScreenFiltersAndManagePermissions` | **PASS** | Emulator Compose UI verified | **PASS** |
| **UPD-16** | Remove raw ISO DB sync string from Privacy screen | `PrivacyScreen.kt` | Source inspection | **PASS** | Desktop verified | **PASS** |
| **UPD-17** | Functional Privacy filter pills | `PrivacyScreen.kt` | `Qa24InstrumentationTest.privacyScreenFiltersAndManagePermissions` | **PASS** | Emulator Compose UI verified | **PASS** |
| **UPD-18** | Grouped Scan Session cards + safe v1→v2 DB migration | `ScanHistoryDatabase.kt`, `HistoryScreen.kt`, `MainActivity.kt` | `Qa24UpdatesTest.UPD-18*`, `Qa24InstrumentationTest.dbMigrationV1ToV2PreservesHistoryAndIsolatedClearHistory` | **PASS** | Desktop + Emulator verified | **PASS** |
| **UPD-19** | Human-readable MB/GB file sizes | `HistoryScreen.kt` | `Qa24UpdatesTest.UPD-19*`, `Qa24InstrumentationTest.historyScreenFiltersAndClearConfirmation` | **PASS** | Desktop + Emulator verified | **PASS** |
| **UPD-20** | History filters & Clear confirmation | `HistoryScreen.kt` | `Qa24InstrumentationTest.historyScreenFiltersAndClearConfirmation`, `dbMigrationV1ToV2*` | **PASS** | Emulator verified | **PASS** |
| **UPD-21** | Sourced Indian telecom DNS registry (Jio/Airtel/BSNL/Vi; CGNAT `CAUTION`) | `WifiSecurityAuditor.kt` | `Qa24UpdatesTest.UPD-21 and UPD-23*` (incl. IPv4/IPv6/CGNAT/malformed inputs) | **PASS** | Desktop verified; live SIM cellular DNS pending phone | **PARTIAL** |
| **UPD-22** | Wi-Fi SSID/band & `Enable Private DNS` Settings Intent | `WifiSecurityAuditor.kt`, `WifiSecurityScreen.kt` | `Qa24InstrumentationTest.managePermissionsAndPrivateDnsAndroidIntentsResolve`, `wifiSecurityScreenRendersPrivateDnsShortcutAndDashboardTiles` | **PASS** | Emulator verified; live Wi-Fi SSID/band pending phone | **PARTIAL** |
| **UPD-23** | Consistent Wi-Fi `WARNING` / `CRITICAL` / `SAFE` colors | `WifiSecurityAuditor.kt`, `WifiSecurityScreen.kt` | `Qa24UpdatesTest.UPD-21 and UPD-23*`, `QaRemediationTest.ft06_*` | **PASS** | Desktop + Emulator verified | **PASS** |
| **UPD-24** | Tablet portrait & landscape 4-column dashboard | `DashboardScreen.kt` | `Qa24InstrumentationTest.dashboardScreenDisplaysKeyTilesWithoutClipping` + screenshots | **PASS** | Emulator verified | **PASS** |

**Totals:** **17 PASS**, **7 PARTIAL** (hardware/live-SIM/Play Store verification pending user installation on physical phone), **0 PENDING/BLOCKED**.

---

## 4. Artifact, Security & Integrity Summary

- **Release APK:** `D:\BI-Antivirus\release\BI_Antivirus_Android_v2.7.8.apk` (`7,456,361` bytes)
  - **APK SHA-256:** `ff8b282c1b8e9a412b583558929c92113340ab5f0873d6f3e6781e91d1bac980` (`release\SHA256_MANIFEST_v2.7.8.txt`)
  - **Signer SHA-256:** `246a5726817e1afb96b3f107ca00e88a76636f62c3d50109ad9f0e1109641917` (`CN=BI Antivirus Enterprise` — **identical to `v2.7.7`**)
  - **Manifest:** `com.biantivirus.security`, `versionCode='23'`, `versionName='2.7.8'`, `sdkVersion='26'`, `targetSdkVersion='34'`
- **CodeRabbit Limitation:** Hosted CodeRabbit MCP is authenticated for `jitendersainik2006-ops/BI-Antivirus`, but local `coderabbit` CLI is not installed on Windows to review uncommitted local diffs without pushing.
- **Preservation:** `bi_antivirus/` untouched, all 7 `data/*.db` SHA-256 hashes unchanged, `data/threat_intel_ecdsa_private.key` intact (`92` bytes), `scripts/issuer/issue_license.py` preserved, and zero Git commit/push/tag/release performed.
