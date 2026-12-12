# BI Antivirus Changelog

## v2.7.4 (Android)
- **Permission onboarding:** Added a first-launch permission overview with live camera status and clear feature-specific purposes; optional notifications retain Allow/Not Now choices. Camera, selected-file access, installed-app inspection and Web Protection remain action-triggered, and onboarding completion is persisted.
- **Detection documentation:** Added `docs/BI_ANDROID_DETECTION_ENGINE.md` describing the existing Android file/app/web inspection architecture, evidence handling, conservative classification, permission boundaries, and limitations based on the completed 15-app public-feature review.
- **Android version:** Set application version to 2.7.4 (`versionCode` 19). Windows remains on v2.7.3.
- **Verification:** `126/126` Android unit tests passed; debug and release APKs built; release APK identity/version and v2 signature verified. No emulator or physical device was available for install/launch testing.

## v2.7.3 (Release Candidate)
- **Security and compatibility:** Bounded streaming APK inspection, quarantine restore path confinement, resilient local DNS fallback and counters, parent-domain scam matching, Android API 26–34 bounded stream reads, and Windows path-boundary exclusions.
- **Android:** Added user-started QR scanning with in-memory CameraX/ZXing frame analysis, QR threat verdicts without automatic link opening, optional usage-access privacy information, and local DNS-only Web Shield controls. QR frame conversion handles row/pixel strides and crop bounds; physical QR capture remains untested.
- **Windows:** Added unique non-destructive writable-directory probes; aligned Setup metadata with 2.7.3 and removed the default-checked unused quick-scan task.
- **Verification:** Current Android result is `126/126` unit tests passing. Current targeted Windows result is `9/9`; prior full Windows coverage passed all `358` unique cases across the restricted full run and two targeted reruns. Windows Setup is built but Authenticode unsigned. Physical Android device testing remains pending.

## v2.5.0 (Pushed to `main` — Pending Separate GitHub Release Approval)
- **Smart CPU Cooling (Windows + Android):** Real CPU utilization monitoring (`GetSystemTimes` on Windows, `/proc/stat` on Android where accessible), High CPU warning (`>= 80%`), honest temperature reporting (`Unavailable` when OS/SELinux restricts sensors), and user-controlled Smart Cooling Mode reducing app-side background refreshes & scan concurrency without claiming hardware fan control.
- **Smart Battery Saver (Windows + Android):** Real battery % and charging status (`GetSystemPowerStatus` on Windows, `BatteryManager` on Android), Low Battery warning (`<= 20%` on battery), honest `Desktop / AC-Only (No Battery Detected)` reporting when no battery is present, and Battery Saver ON/OFF toggle that reduces animations and optimizes scan pacing without aggressive task killing.
- **Device Performance Center:** Unified CPU, RAM (`GlobalMemoryStatusEx` / `ActivityManager.MemoryInfo`), and Battery view with `Good` / `Normal` / `High` indicators and **One-Tap Optimize** with confirmation and real before/after readings.
- **Verification:** `348/348` Windows tests passing; `105/105` Android unit tests passing; physical Android phone testing remains PENDING.

## v2.4.0 (Published GitHub Release)
- **Premium Styling & Theme Presets (Windows + Android):** Added 3 instant-switching themes (`Classic Black & Gold`, `Midnight Dark`, `Clean Light`) with full restart persistence.
- **Accent Color Customization:** Added `Gold`, `Blue`, `Purple`, and `Green` accent options plus one-click `Reset to Default` in Settings.
- **Smooth UI Effects Toggle:** Added `Smooth UI Effects` ON/OFF toggle in Settings (controls page/Crossfade transitions on Android and UI effects preference on Windows).
- **Android Build & Policy:** Bumped to `versionCode = 12`, `versionName = "2.4.0"`, signed with RSA-2048 v2 scheme, preserving strict user-initiated-only scanning.
- **Verification:** `343/343` Windows automated tests passing; `103/103` Android unit tests passing; physical Android phone testing remains PENDING.

## v2.3.0 (Local Build)
- **Windows & Android Platform Alignment:** Version `2.3.0` (`versionCode = 11` on Android) unifying all `v1.3.0`–`v2.2.0` security engines, UI/UX refinements, duplicate quarantine protection, and offline threat intelligence.
- **Security Engines:** Multi-DEX bytecode disassembly (`dexlib2`), X.509/PKCS#7 certificate inspection (`BouncyCastle`), PDF/OOXML macro detection, LOLBin/script/ransomware heuristics, open-redirect URL protection, Zip Slip/archive inspection, and `SecurityHealthCenter`.
- **UI/UX:** Black & Gold theme, Eagle emblem, `StatusShield` metallic gold perimeter, `CircularScanRing` live progress arc, and `ScanView` Threat Details report dialog.

## v2.2.0 (Local Release Candidate)
- **Windows UI/UX:** Upgraded `StatusShield` with metallic gold perimeter ring and added `CircularScanRing` progress arc in `ScanView` driven by real scan callbacks.
- **Quarantine Reliability (Windows + Android):** Added duplicate active quarantine entry prevention for identical `(original_path, sha256)` records in `QuarantineManager` / `QuarantineManager.kt`.
- **Android Security & Compatibility:** Preserved multi-DEX bytecode analysis (`dexlib2`), X.509/PKCS#7 certificate inspection (`BouncyCastle`), PDF/OOXML macro inspection, open-redirect URL protection, and user-initiated-only scanning policy.

## v2.1.0 (Local Release Candidate)
- Added PDF `/Launch`/`/JavaScript` and OOXML `vbaProject.bin` macro inspection on Windows and Android.
- Fixed Android `FileTypeChecker` OOXML `.docx`/`.xlsx`/`.pptx` ZIP header recognition.
- Added open-redirect URL query detection and `WebVerdict.UNKNOWN` handling, plus Windows `SecurityHealthCenter`.

## v2.0.0 (Local Release Candidate)
- Added LOLBin, credential-dump, ransomware-prep, and reverse-shell heuristics on Windows.
- Added Android cross-API DEX correlation (`COMBO:CRYPTO_CLIPPER`, `COMBO:SURVEILLANCE_SPYWARE`, `COMBO:RANSOMWARE_FILE_LOCKER`) and verified incremental offline signature updates.

## v1.4.0 (Local Release Candidate)
- Upgraded Android `DexBytecodeAnalyzer` to inspect all `classes*.dex` files (`classes.dex`–`classes12.dex`) and added `ApkManifestInspector`.
- Added Windows `ScanView` Threat Details report dialog and `RealTimeGuard.get_diagnostics()`.

## v1.2.1 (Published GitHub Release)
- Polished Black & Gold CSS/theme and first-time permission onboarding across Windows and Android.
