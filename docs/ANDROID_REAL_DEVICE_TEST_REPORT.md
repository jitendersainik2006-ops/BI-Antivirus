# Android Real-Device & Emulator Test Report (`v2.7.3`)

**Project:** BI Antivirus (`D:\BI-Antivirus`)<br>
**Release Candidate:** `release/BI_Antivirus_Android_v2.7.3.apk` (`versionCode=18`, `versionName="2.7.3"`, `7,220,575` bytes / `6.89 MB`, SHA-256 `3cc74ec83fa8b6ec2564390eb7fee70305d5eb86d33818c09e2f2109a6ff8a85`)<br>
**Host Environment:** Windows 11, JDK 17 (`D:\Android\jdk-17`), Gradle 8.7 (`D:\Android\gradle-8.7`), Android SDK Build-Tools `34.0.0`

---

## 1. Automated JVM Unit Tests (**PASS**)
- **Command:** `D:\Android\gradle-8.7\bin\gradle.bat testDebugUnitTest assembleDebug assembleRelease --no-daemon`
- **Result:** `ANDROID_UNIT_TESTS: total=126 failures=0 errors=0 skipped=0` (`BUILD SUCCESSFUL`; verified from 34 test-result XML files)
- **APK v2 Signature (`apksigner.bat`):** `Verified using v2 scheme (APK Signature Scheme v2): true` (`RSA`, `2048`-bit, SHA-256 `246a5726817e1afb96b3f107ca00e88a76636f62c3d50109ad9f0e1109641917`)
- **Post-emulator-cleanup build check:** `assembleRelease --no-daemon --no-watch-fs` -> `BUILD SUCCESSFUL` after emulator package removal and empty API 34 image residue cleanup; Android platform/build tools were preserved.

---

## 2. Android 14 Emulator E2E Verification (`emulator-5554`, `sdk_gphone64_x86_64`, API 34) (**PASS**)
Installed `emulator` + `system-images;android-34;google_apis;x86_64`, created AVD `bi_api34`, booted (`EMULATOR_BOOTED_IN_48s`), and executed live UI + service tests:

| Test Flow | Observed Evidence | Status |
|---|---|---|
| Fresh APK install & Onboarding | `Performing Streamed Install: Success`, `01_onboarding.png`, `01b_onboarding_permissions.png` | **PASS (Emulator)** |
| `POST_NOTIFICATIONS` Allow + System Dialog | Real Android 14 dialog captured (`02_notification_dialog.png`), tapped `Allow` | **PASS (Emulator)** |
| `POST_NOTIFICATIONS` / `CAMERA` `Not Now` Flow | Tapped `Not Now` on Onboarding and QR Scanner; app remained usable in limited mode (`APP_CRASH_LINES: 0`) | **PASS (Emulator)** |
| 5-Category Permission Dashboard | Verified in Settings (`05_permission_dashboard.png`) showing `GRANTED` / `DENIED` states and action buttons | **PASS (Emulator)** |
| Camera QR Security Scanner | `Allow Camera` -> real system dialog (`07_camera_system_dialog.png`) -> `While using the app` -> `Start Scanner` -> active CameraX preview (`08_qr_scanner_active.png`, green camera indicator) -> `Stop Scanner` | **PASS (Emulator)** |
| Local DNS-Only VPN Web Shield | `Enable Local DNS Shield` -> real Android VPN consent (`10_vpn_consent_dialog.png`) -> `OK` -> `VPN_SERVICE_RUNNING: True` (`11_vpn_active.png` with VPN key icon) -> `Disconnect VPN` | **PASS (Emulator)** |
| Installed App Scan + UI Fix | Scanned `com.biantivirus.security` (`VERIFIED`, 10 permissions, cert `246a5726817e...`, 4 `.so`, 10129 classes); spotted & fixed `"Scan Apps"` button wrapping (`12_scan_apps_fixed.png`) | **PASS (Emulator)** |
| Privacy Audit + Usage Access Card | Verified `PrivacyScreen` (`14_privacy_usage_access.png`) | **PASS (Emulator)** |
| Logcat Crash Check | `APP_CRASH_LINES: 0` across all flows | **PASS (Emulator)** |

---

## 3. Physical Android Device Checks (**PENDING**)
No physical phone is attached (`adb devices -l` had no physical hardware). The following remain **PENDING** until tested on a real physical phone:
1. Physical-device camera decoding of printed/screen QR codes (emulator used emulated camera).
2. Live installed-app scanning across diverse Play Store / OEM / sideloaded apps on a user phone.
3. Physical-device battery, RAM, and OEM battery-killer behavior (Xiaomi/Samsung/Oppo/Vivo).

The current unit tests include `QrFrameBufferTest` coverage for row stride, pixel stride/crop, and malformed/truncated image-plane layouts. Those tests validate frame conversion logic; they do not substitute for physical-camera QR decode testing.
