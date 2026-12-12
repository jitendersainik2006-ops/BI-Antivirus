# Release Readiness Report — BI Antivirus `v2.7.3` (Local Candidate)

**Project:** `D:\BI-Antivirus`<br>
**Target Version:** `v2.7.3` (release candidate; publication status will be recorded after GitHub verification)<br>
**Pre-Audit Backup:** `D:\BI-Antivirus\backups\pre_v273_master_20261211_150751`

---

## 1. Verified Release Artifacts & SHA-256 Manifest
Manifest: `D:\BI-Antivirus\release\SHA256_MANIFEST_v2.7.3.txt`

Artifact sizes and SHA-256 values are maintained in `release/SHA256_MANIFEST_v2.7.3.txt`. The report is included in Windows documentation bundles, so it points to the manifest instead of embedding hashes for packages that contain the report itself.

---

## 2. Verification Breakdown (Automated vs Emulator vs Physical Device)

### Automated Test Results
- **Android Unit Tests (`testDebugUnitTest`):** `34` XML test files, `126` total tests, `0` failures, `0` errors, `0` skipped (`BUILD SUCCESSFUL`; Gradle reports the already-tested tasks up to date). Includes CameraX Y-plane stride/crop buffer tests.
- **Android Release APK v2 Signature (`apksigner.bat`):** `Verified using v2 scheme (APK Signature Scheme v2): true` (`CN=BI Antivirus Enterprise, OU=Black Intel Cyber Defense Platform, O=Black Intel Security`).
- **Post-Emulator-Removal Android Build Verification:** `gradle.bat testDebugUnitTest assembleRelease --no-daemon` completed successfully after emulator package removal; the later empty image-directory cleanup did not change SDK platform/build tools.
- **Windows Automated Suite:** Earlier full run exercised `358` unique cases: `356` passed in the restricted run and two registry/context cases passed in a targeted rerun. Current targeted regression passed `9/9` tests (`test_v271_cross_device_compat` and `test_scanner`). A subsequent full-suite invocation was interrupted before a final summary; it is not counted as a completed run.
- **Windows Setup EXE:** Recompiled successfully with Inno Setup 6.7.3; PE file/product versions are `2.7.3.0` / `2.7.3`. Authenticode status is **NotSigned** (no code-signing certificate was available).
- **Windows Portable ZIP:** All `284` entries read successfully; generated root guide identifies v2.7.3; invalid zero-byte emulator screenshot is excluded.

### Android 14 Emulator (`emulator-5554`, `bi_api34`, API 34) — **PASS**
- Fresh install & Onboarding (`01_onboarding.png`, `01b_onboarding_permissions.png`).
- `POST_NOTIFICATIONS` `Allow` (system dialog `02_notification_dialog.png`) & `Not Now` limited mode.
- 5-Category Permission Dashboard (`05_permission_dashboard.png`).
- Camera QR Security Scanner: `Allow Camera` (system dialog `07_camera_system_dialog.png`) -> `Start Scanner` (`08_qr_scanner_active.png`) -> `Stop Scanner` + `Not Now` denial flow.
- Local DNS-Only VPN Web Shield: `Enable Local DNS Shield` -> VPN consent (`10_vpn_consent_dialog.png`) -> `VPN_SERVICE_RUNNING: True` (`11_vpn_active.png`) -> `Disconnect VPN`.
- Fixed `"Scan Apps"` 3-line wrap -> verified clean single-line button in `12_scan_apps_fixed.png`.
- Logcat crash check: `APP_CRASH_LINES: 0`.

### Windows Live Desktop Screenshots — **BLOCKED**
- **Status:** **BLOCKED** in non-interactive Session 0 (`PIL.ImageGrab` / `PrintWindow` cannot capture a live DWM desktop surface; headless Tkinter 7-section layout `1080x720` **PASS**).

### Physical Android Device — **PENDING**
- **Status:** **PENDING** (no physical phone attached; physical camera QR decode, diverse Play Store/OEM/sideloaded apps, and real-device battery/OEM killer behavior await a connected phone).

### Regression mapping
- Windows runtime config/scanner: `test_v271_cross_device_compat` and `test_scanner` (**9/9 current targeted checks passed**).
- Android scanner, permissions, APK inspection, quarantine, QR analysis/frame layout, and DNS codec: corresponding unit test classes in `android/app/src/test`; complete current result is **126/126 passed**.
- Installer/package changes: successful Inno Setup compile, version metadata inspection, ZIP full-entry read, and APK v2 signature/package identity checks.

---

## 3. Key Competitor Analysis & Code Weakness Fixes
1. **Streaming & Bounded Memory Scanning:** Replaced `readBytes()` in `ScannerEngine.kt` with 64 KB streaming pass + 32 MB inspection cap (`GAP-01`).
2. **Quarantine Path Sanitization:** Sanitized restore target path in `QuarantineManager.kt` via `File(...).name` and canonical boundary check (`GAP-02`).
3. **Resilient Local DNS VPN:** Added `1.1.1.1` fallback DNS and atomic counters in `LocalWebVpnService.kt` (`GAP-03`).
4. **Subdomain Scam Matching:** Extended `WebReputationAuditor.kt` to match parent domain suffixes (`GAP-04`).
5. **Path Boundary Exclusions:** Updated `bi_antivirus/core/scanner.py` `_is_excluded` to match normalized path boundaries and bare folder names (`GAP-05`).
6. **UI Button Text Wrap:** Fixed `"Scan Apps"` wrap across 3 lines in `ScannerScreen.kt` (`GAP-06`).
7. **Android API 26-34 Backward Compatibility:** Replaced Java 9 `readNBytes()` in `CertificateInspector.kt`, `ApkManifestInspector.kt`, and `DexBytecodeAnalyzer.kt` with `readStreamBounded` (`GAP-07`).
8. **Dynamic Runtime Paths:** Converted hardcoded EDR/patch report footer strings in `incident_graph.py`, `patch_view.py`, `pe_view.py`, and `test_scanner.py` to use `{RUNTIME_ROOT}` (`GAP-08`).

---

## 4. Release Gate Decision
- **Local Candidate:** Builds and automated checks verified as described above; Windows Setup is unsigned and physical Android checks remain pending.
- **GitHub Publication:** Pending final repository/diff review and publication verification.
