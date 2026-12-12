# Deep Competitor Analysis — 15 Mobile Antivirus & Security Applications

**Project:** BI Antivirus (`v2.7.3`)<br>
**Date:** 2026-12-11<br>
**Research Sources:**<br>
- Google Play Protect Developer Documentation (`developers.google.com/android/play-protect`)
- OWASP Mobile Application Security Testing Guide (`mas.owasp.org/MASTG/`)
- Android Platform Security & `PackageManager` / `VpnService` / `UsageStatsManager` / `CameraX` API specs (`developer.android.com`)
- AV-TEST & AV-Comparatives public Android Security methodology & battery/performance reports
- Open-Source Architecture References: **Hypatia** (GPLv3+ on-device Android scanner architecture), **ClamAV** (GPLv2 signature/bytecode/streaming scanning), **YARA** (BSD-3-Clause structured pattern rules)

*No proprietary code or decompiled competitor binaries were used.*

---

## 1. Detailed Working Methods & Architecture of the 15 Competitors

### 1. Bitdefender Mobile Security
- **Working Method & Architecture:** Hybrid thin-client + on-device anomaly engine. Computes APK hashes & structural metadata locally and queries Bitdefender Cloud for verdict/reputation; runs **App Anomaly Detection** on-device to spot behavioural shifts.
- **Permissions & Onboarding:** Progressive, feature-gated onboarding. `Usage Access` and `Accessibility` are requested only when enabling **Scam Alert / Web Protection**, with clear plain-language cards.
- **Web, QR & Quarantine:** Web Protection inspects URLs via Accessibility browser-bar hooks or local VPN; Quarantine relies on Android uninstall (`ACTION_DELETE`) for apps and SAF/user-confirmed removal for files.
- **Limitations:** Requires cloud connectivity for full reputation; Accessibility permission carries high OS trust surface.

### 2. Kaspersky
- **Working Method & Architecture:** Combines local signature database with **Kaspersky Security Network (KSN)** cloud heuristics and **APK/DEX static parsing**.
- **Permissions & Onboarding:** Guided setup with explicit OEM battery/autostart warnings (Xiaomi/Oppo/Vivo/Huawei) to keep user-configured protection alive.
- **Web, QR & Quarantine:** Dedicated **QR Scanner** requests `CAMERA` on demand, decodes QR payloads, checks URLs against KSN phishing lists before opening; never auto-opens links.
- **Limitations:** Full web filtering requires Accessibility or VPN; background monitoring impacts battery on older devices if OEM exemptions are misconfigured.

### 3. ESET Mobile Security
- **Working Method & Architecture:** Multi-layer static scanner (signatures + heuristic/structural APK checks) backed by **ESET LiveGrid** cloud telemetry.
- **Permissions & Onboarding:** Streamlined wizard separating core manual scanning (minimal permissions) from optional Anti-Theft / Anti-Phishing (Device Admin / Accessibility).
- **Web, QR & Quarantine:** Anti-phishing blocks malicious domains; file quarantine isolates downloads with SHA-256 verification.
- **Limitations:** Offline detection coverage is narrower than LiveGrid cloud reputation.

### 4. Norton 360
- **Working Method & Architecture:** **App Advisor** evaluates apps pre-install (Play Store) and post-install using static + cloud ML behavioural profiles, separating **Privacy Risk** from **Malware**.
- **Permissions & Onboarding:** Explains each permission next to the specific module (Web, Wi-Fi, App Advisor).
- **Web, QR & Quarantine:** **Safe Web** local VPN/Accessibility filter + on-demand QR scanner; never flags benign apps purely for using `DexClassLoader` or `CAMERA`.
- **Limitations:** Heavy reliance on cloud reputation for zero-day APKs.

### 5. Avast Antivirus
- **Working Method & Architecture:** Shared Avast/AVG cloud-assisted signature + heuristic engine, Wi-Fi inspector, and **Web Shield** via local `VpnService`.
- **Permissions & Onboarding:** Tiered consent flow; allows skipping optional shields while keeping on-demand scanning functional.
- **Web, QR & Quarantine:** Local VPN filters phishing/malware domains; supports large-APK inspection without OOM crashes by streaming/capping buffers.
- **Limitations:** Broad storage prompts and ad-supported free tier UX friction.

### 6. AVG Antivirus
- **Working Method & Architecture:** Shares Avast's detection core (cloud signatures, PUA classification, install-time package receiver + on-demand sweep).
- **Permissions & Onboarding:** Same tiered prompt model; clearly labels optional vs core access.
- **Web, QR & Quarantine:** Web Shield (`VpnService`) + SAF/storage cleanup.
- **Limitations:** Same cloud dependency and storage footprint as Avast.

### 7. Avira Antivirus
- **Working Method & Architecture:** Lightweight **Privacy Advisor**-first architecture: audits app permission exposure separately from signature-based malware scanning.
- **Permissions & Onboarding:** Minimal initial permission footprint; defers optional permissions until feature activation.
- **Web, QR & Quarantine:** Web protection + low-background-overhead scanner.
- **Limitations:** Fewer deep DEX disassembly heuristics compared to enterprise tools.

### 8. McAfee Mobile Security
- **Working Method & Architecture:** Storage sweep + behavioural app profiling + **Safe Browsing** (`VpnService`) + Wi-Fi security checks.
- **Permissions & Onboarding:** Guided setup explaining why each shield needs access.
- **Web, QR & Quarantine:** Local VPN blocks known phishing/C2 domains; QR/link checker inspects URLs before launch.
- **Limitations:** Cloud-dependent URL reputation.

### 9. Sophos Intercept X for Mobile
- **Working Method & Architecture:** Ad-free enterprise/BYOD security engine powered by **SophosLabs** threat intel, PUA separation, **Device Posture / OS Security Advisor**, and **QR Code Scanner**.
- **Permissions & Onboarding:** Exemplary minimal-permission posture: separates OS configuration issues, privacy exposure, and malware cleanly.
- **Web, QR & Quarantine:** Web Filtering (`VpnService`/browser) + Camera QR Scanner that inspects destination URLs without auto-opening.
- **Limitations:** Enterprise MDM features require Sophos Central management.

### 10. Google Play Protect
- **Working Method & Architecture:** OS-privileged static + dynamic sandbox + ML pipeline (`PackageManager` + Google Play Signing verification + provenance). Combines **certificate identity + provenance + multi-signal DEX/API analysis**.
- **Permissions & Onboarding:** OS-integrated; zero user permission prompts.
- **Web, QR & Quarantine:** Paired with Chrome Safe Browsing; can disable/uninstall harmful apps at OS level.
- **Limitations:** Not available on de-Googled/AOSP devices; privileged OS APIs unavailable to third-party apps.

### 11. Trend Micro Mobile Security
- **Working Method & Architecture:** Pre-install/on-demand app scanner + cloud ML + **Web Guard** (`VpnService`/Accessibility) + **Pay Guard** + QR scanner.
- **Permissions & Onboarding:** Feature-tied prompts; explains smishing/web risks clearly.
- **Web, QR & Quarantine:** Local VPN/Accessibility URL inspection + QR link safety check.
- **Limitations:** SMS/notification inspection raises privacy trade-offs not suitable for zero-telemetry offline apps.

### 12. F-Secure
- **Working Method & Architecture:** Banking/browsing-focused static + cloud reputation engine with strict separation between high-confidence malware and benign/unknown apps.
- **Permissions & Onboarding:** Simple, low-friction onboarding focused on Safe Browsing (`VpnService`) and App Scan.
- **Web, QR & Quarantine:** Local VPN Safe Browsing + Banking Protection.
- **Limitations:** Minimal offline-only heuristics when disconnected.

### 13. G Data Mobile Security
- **Working Method & Architecture:** Multi-signal static + permission tracker + **Web Protection**; avoids single-indicator false positives by requiring corroborated rules.
- **Permissions & Onboarding:** Clear permission breakdown per installed app.
- **Web, QR & Quarantine:** URL phishing filter + Quarantine/uninstall guidance.
- **Limitations:** Larger signature footprint when offline databases are bundled.

### 14. AhnLab V3 Mobile Security
- **Working Method & Architecture:** Transaction/banking-focused heuristic + signature + URL/smishing inspection with battery-friendly on-demand scans.
- **Permissions & Onboarding:** Explains security checks clearly; avoids unnecessary background wakelocks.
- **Web, QR & Quarantine:** URL/QR inspection + Malware helper/uninstall.
- **Limitations:** Region-tuned threat intelligence.

### 15. TotalAV Mobile Security
- **Working Method & Architecture:** Card-based dashboard + **WebShield** (`VpnService`) + **QR/Link check** + **Device Performance / Cleanup**.
- **Permissions & Onboarding:** Simple beginner-friendly cards with clear ON/OFF toggles.
- **Web, QR & Quarantine:** Local VPN WebShield + SAF/cache cleanup.
- **Limitations:** Cloud-dependent reputation; performance boosters cannot physically cool hardware.

---

## 2. Cross-Competitor Architectural Comparison Matrix

| App | Detection Model | Permissions Onboarding | Web & Phishing Shield | QR Security Scanner | Quarantine Implementation | Background Policy |
|---|---|---|---|---|---|---|
| **1. Bitdefender** | Cloud reputation + on-device App Anomaly | Progressive, on-demand feature cards | Local VPN / Accessibility | Integrated with cloud reputation | OS uninstall + file removal | Periodic background sweep |
| **2. Kaspersky** | KSN Cloud + on-device signature DB | Guided setup + OEM autostart warnings | Accessibility / VPN | Dedicated Camera scanner (no auto-open) | Isolated vault | Resident background service |
| **3. ESET** | LiveGrid cloud + multi-layer static DEX | Tiered wizard (core vs optional) | Local VPN DNS / browser hook | Link preview | AES-encrypted vault | Scheduled / background monitor |
| **4. Norton 360** | App Advisor (cloud ML + static) | Modular module cards | Safe Web VPN / Accessibility | On-demand Camera QR | Application removal prompt | Battery-optimized background scan |
| **5. Avast** | Cloud signature stream + APK static | Free-tier consent flow | Local WebShield VPN | QR scanner | In-app quarantine vault | Resident scanner service |
| **6. AVG** | Shared Avast cloud engine | Tiered consent flow | Local WebShield VPN | QR scanner | In-app quarantine vault | Resident scanner service |
| **7. Avira** | Privacy Advisor + cloud signatures | Minimal initial permission footprint | Web Protection VPN | Link inspector | Isolated quarantine | Low-overhead background check |
| **8. McAfee** | Cloud ML + local heuristics | Guided permission walk-through | Safe Browsing VPN | QR checker | OS uninstall trigger | Periodic background audit |
| **9. Sophos** | SophosLabs cloud + on-device rules | Exemplary minimal permissions | Local VPN filtering | Camera QR scanner | Enterprise quarantine | Configurable MDM scan |
| **10. Play Protect** | OS-level cloud ML + signing validation | Zero user prompts (OS-native) | Chrome Safe Browsing | Integrated Google Lens | OS package disable / removal | Continuous background sweep |
| **11. Trend Micro** | Cloud ML + pre-install hook | Feature-gated permission cards | Web Guard VPN | QR reader with URL safety | In-app quarantine | Real-time package install receiver |
| **12. F-Secure** | Banking-focused cloud reputation | Low-friction permission setup | Safe Browsing VPN | Link validator | File quarantine | Minimal background overhead |
| **13. G Data** | Dual-engine cloud + local signatures | Transparent permission list | Web Protection VPN | QR scanner | Quarantine vault | Scheduled background scans |
| **14. AhnLab V3** | Heuristic + cloud signatures | Clear permission explanation | URL & smishing filter | QR code auditor | File isolation | Battery-friendly on-demand |
| **15. TotalAV** | Cloud reputation + storage cleaner | Simple card toggles | WebShield VPN | QR link check | Quarantine folder | Background service |
| **BI Antivirus v2.7.3** | **100% On-device signatures + Multi-DEX + X.509 + Entropy + Authenticode** | **5-Category Dashboard + zero unneeded permissions + SAF storage** | **Local DNS-only VPN (`VpnService`) + offline reputation** | **CameraX + ZXing on-demand scanner (zero auto-open)** | **AES-256-GCM / HMAC authenticated vault + canonical traversal sanitization** | **Zero auto-scans; User-initiated Foreground Service with notification** |

---

## 3. Cross-Competitor Architectural Takeaways & Applied Improvements in BI Antivirus
1. **Streaming & Bounded Memory Scanning:** Production scanners (ClamAV, Avast, Bitdefender) stream-hash large files in fixed 64 KB chunks rather than calling `readBytes()` into heap memory. Implemented in Android `ScannerEngine.kt` and Windows `detector.py`.
2. **Quarantine Path Sanitization:** Restoring quarantined files must sanitize `originalFileName` and enforce canonical path confinement inside `targetDirectory`. Implemented in Android `QuarantineManager.kt` and Windows `quarantine.py`.
3. **Resilient Local DNS VPN:** Local `VpnService` DNS filters must support primary + fallback upstream DNS (`8.8.8.8` -> `1.1.1.1`), thread-safe counters, and parent-domain suffix matching for known scam domains. Implemented in Android `LocalWebVpnService.kt` and `WebReputationAuditor.kt`.
4. **Camera QR Security Scanner:** Competitor tools (Kaspersky, Sophos, Trend Micro) provide dedicated QR safety tools that decode payloads and audit links *without* automatically navigating. Implemented via CameraX + ZXing in `QrScannerScreen.kt` and `QrThreatAnalyzer.kt`.
5. **Honest Classification:** Never mark unlisted/unknown apps or URLs as `VERIFIED`/`SAFE` solely from store provenance or absence of a local match; preserve `UNKNOWN`. Implemented across all scanners.
6. **Backward Compatibility Across Android OS Versions:** Scanners must not rely on Java 9 `readNBytes()` which breaks on Android 8.0-12 (API 26-32). Implemented `CertificateInspector.readStreamBounded(...)` ensuring uniform performance on all supported Android versions.

## 4. Source-Code Inspection Scope and License Notes (2026-12-12)

The 15-product comparison above is based on public product/platform documentation and published test methodology. Most commercial products do not publish their scanner implementation, so their proprietary source was not inspected or decompiled. The source-level review below is limited to public repositories and is not presented as a code audit of those commercial products.

- **ClamAV:** Reviewed the official `clamd/scanner.c` scan path. It calls `cl_scanfile_callback`, tracks scan errors, and uses separate hash and virus callbacks for result metadata. This supports keeping scan results, errors, and hashes explicit. ClamAV is GPL-2.0; no source was copied into BI Antivirus.
- **YARA:** Reviewed the official `libyara/scanner.c` implementation. Its memory-block scanner checks timeouts during block processing, propagates errors, and exposes file and descriptor scan paths. This supports bounded, cancellable inspection and explicit error reporting; BI Antivirus uses its own implementation and does not include YARA code.
- **Hypatia:** Reviewed the public repository metadata and project README. It describes an offline, hash/signature-based Android scanner and identifies the project as AGPL-3.0; the repository is archived. No Hypatia source file was copied or incorporated.

Source references:
- [ClamAV `clamd/scanner.c`](https://github.com/Cisco-Talos/clamav/blob/main/clamd/scanner.c)
- [YARA `libyara/scanner.c`](https://github.com/VirusTotal/yara/blob/master/libyara/scanner.c)
- [Hypatia repository and license](https://github.com/Divested-Mobile/Hypatia)

**Scope limitation:** Source-level analysis is not available for the closed-source internals of the proprietary products in the 15-app comparison. Those entries remain architecture comparisons from public sources, not claims about inspected competitor code.
