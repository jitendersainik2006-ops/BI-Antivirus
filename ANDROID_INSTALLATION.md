# BI Antivirus v1.2.0 — Android Installation Guide

## System Requirements
- **OS:** Android 8.0 (API 26) through Android 14+ (API 34)
- **Architecture:** Universal APK (arm64-v8a / armeabi-v7a / x86_64)
- **Permissions:** Only user-initiated Storage Access Framework (SAF) file/folder pickers and standard package query permissions; no broad `MANAGE_EXTERNAL_STORAGE` required.

---

## Installing `BI_Antivirus_Android_v1.2.0.apk`

1. Download **`BI_Antivirus_Android_v1.2.0.apk`** directly on your Android phone (or transfer it from your PC) from the **Android Downloads** section of the v1.2.0 GitHub Release.
2. *(Optional PC verification via ADB):*
   ```powershell
   (Get-FileHash -Path "BI_Antivirus_Android_v1.2.0.apk" -Algorithm SHA256).Hash
   ```
3. On your Android device, tap the downloaded APK file. If prompted, enable **Install unknown apps** for your browser or file manager, then tap **Install**.
4. **Upgrading:** Installing a newer signed `BI_Antivirus_Android_v1.2.0.apk` updates the app in place while preserving your scan history, quarantine records, and license state.
5. **Uninstalling:** Long-press the BI Antivirus app icon → **App info → Uninstall** (or via **Settings → Apps**).

---

## User-Controlled Scanning Policy
BI Antivirus for Android **never** starts automatic or hidden background scans:
- No automatic scan on app startup or phone restart.
- No automatic scan on app installation or app update.
- No hidden background scanning services or battery-draining daemons.

All scans (Installed Apps, SAF File/Folder Scan, and Web & Scam Link Checks) start **only when you explicitly tap the Scan button**, display live progress, and can be stopped at any time.
