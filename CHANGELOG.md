# BI Antivirus Changelog

## v2.3.0 (Pushed to `main` — Pending Separate GitHub Release Approval)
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
