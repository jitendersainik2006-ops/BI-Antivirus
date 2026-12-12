# BI Antivirus Android Detection and Permission Design (v2.7.4)

## Evidence and scope

This note describes BI Antivirus' own Android implementation and the completed [15-app competitor analysis](COMPETITOR_ANALYSIS_15_APPS.md). The competitor report summarizes public product and platform documentation; proprietary detection internals are not known unless a vendor has published them. No competitor source or protected binary was copied or decompiled. Existing v2.7.3 analysis/tests remain the evidence base for the detection engine; v2.7.4 changes the permission onboarding and Android version metadata.

## Detection workflow

### Files and archives

The user selects files/folders through Android's Storage Access Framework (`ACTION_OPEN_DOCUMENT` / `ACTION_OPEN_DOCUMENT_TREE`). `ScannerEngine` streams input to calculate SHA-256/MD5 and entropy, checks supported formats, looks up known signatures, and applies format-specific static checks. Deep inspection is bounded to 32 MiB in memory while hashing continues over the stream. Archive scanning checks nested entries and executable/script content. Scan results retain evidence, matched rules, severity, and explicit error/unsupported states. Cancellation and pause/resume are cooperative; identical recently clean hashes may use the in-memory clean-result cache.

### Installed applications

`AppScannerEngine` examines package metadata, requested permissions, installer provenance, signing certificates/history, APK manifest/components, and DEX/API indicators where the base APK is readable. Exact threat-database hash matches produce a malicious result. Heuristic findings combine independent indicators (for example, risky DEX/API combinations with sensitive permission combinations); a sensitive permission by itself is not treated as proof. Trusted-store provenance is not itself proof of publisher identity. Publisher verification requires a known certificate identity; otherwise the result remains unknown when evidence is insufficient. Unreadable APK contents are reported as uninspected, not silently treated as analyzed.

Classifications are `VERIFIED`, `UNKNOWN`, `SUSPICIOUS`, and `MALICIOUS`, with confidence, evidence, explanation, and recommended action attached to app results. A clean file scan means no detection by the available local rules; it is not a guarantee that the file is safe.

### Web, QR, and quarantine

Web URL checks use the local `WebReputationAuditor`; QR decoding feeds the same URL threat analysis. The optional Web Shield uses Android's VPN consent flow for local DNS filtering and does not claim to inspect encrypted page content. Quarantine uses the existing encrypted vault and restore path protections; user confirmation is retained for destructive remediation. Scan services start only after user action and expose cancellation.

## Permission architecture

- Camera: requested only when the user starts QR scanning.
- Photos/files: Android SAF picker grants access only to chosen items; no broad media or all-files permission is requested.
- Notifications: optional runtime permission on Android 13+ for user-started scan progress; denial does not prevent scans.
- Installed apps: package metadata visibility is declared for the app-scan feature; Android visibility and distribution-policy requirements remain applicable.
- Web protection: optional `VpnService.prepare` consent is shown when enabled. Usage access is optional and opened through Android Settings.
- Onboarding records completion in app preferences so it is not shown repeatedly. Permission state is refreshed on resume, and Settings exposes the permission dashboard.

The v2.7.4 onboarding now summarizes purpose and current/contextual status for camera, selected files, installed-app inspection, Web Protection, and notifications. It does not request every access on first launch: camera, file picker, app scan, and VPN are action-triggered; notification permission remains optional with Allow and Not Now choices.

## Competitor research takeaways

The 15-app report records product-level features from public documentation and separates them from undisclosed algorithms. Selected broadly established techniques reflected in BI's existing design include layered signature plus static/heuristic inspection, package/certificate and permission review, URL reputation checks, user-confirmed quarantine, and conservative unknown classification. The report's comparison table and per-product source notes are the detailed evidence; no claim is made about vendors' private model weights, signature contents, or undisclosed false-positive rates.

## Risk scoring and limitations

Findings use rules and correlated evidence, not a calibrated probability that an app is malware. Confidence is a relative rule score and should not be read as a statistical likelihood. Hash signatures only cover known samples; heuristics can miss novel malware and can produce false positives. Android sandbox restrictions may prevent reading some installed APK payloads. App visibility and VPN behavior depend on Android version, device policy, and distribution channel. There is no claim of complete device inspection, 100% detection, or access to other apps' private data. Physical-device validation is required for OEM-specific permission, picker, VPN, and lifecycle behavior.
