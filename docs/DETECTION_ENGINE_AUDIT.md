# Detection Engine Audit (`v2.7.3`)

**Project:** BI Antivirus (`D:\BI-Antivirus`)<br>
**Audited Modules:** `AppScannerEngine.kt`, `DexBytecodeAnalyzer.kt`, `ApkManifestInspector.kt`, `CertificateInspector.kt`, `ArchiveInspector.kt`, `ScannerEngine.kt`, `QuarantineManager.kt`, `QrThreatAnalyzer.kt`, `WebReputationAuditor.kt`, `bi_antivirus/core/`

---

## 1. Key v2.7.3 Detection & Scanning Improvements
1. **Natural Multi-DEX Ordering Fix (`DexBytecodeAnalyzer.analyzeApkFile`):**
   - Previously, `ZipInputStream` iterated APK entries in archive/lexical order, which caused `classes10.dex`..`classes13.dex` to consume the 40 MB buffer cap before `classes2.dex` on large multi-DEX builds (such as the CameraX-enabled debug APK).
   - Updated `analyzeApkFile` to sort `classes*.dex` numerically (`classes.dex`, `classes2.dex`, `classes3.dex`, ...) via `ZipFile`, guaranteeing `classes2.dex` and primary DEX files are always inspected first.
   - Verified on the real 73.1 MB multi-DEX `app-debug.apk` (13 DEX files) and clean `app-release.apk` (`AdvancedUpgradeV140Test`: **PASS**).
2. **QR & URL Threat Engine (`QrThreatAnalyzer.kt` + `WebReputationAuditor.kt`):**
   - Classifies payloads into `SAFE`, `UNKNOWN`, `SUSPICIOUS`, or `MALICIOUS` with explicit evidence and recommended actions.
   - Never classifies unlisted HTTPS domains or plain text as `MALICIOUS` or guaranteed `SAFE` (`UNKNOWN` preserved).
   - Flags `javascript:` / `data:` / `vbscript:` URIs, raw IP phishing URLs, credential-harvesting tokens, cleartext HTTP, and direct `.apk` downloads.
3. **Evidence-Based App Classification (`AppScannerEngine.kt`):**
   - Preserves `VERIFIED`, `UNKNOWN`, `SUSPICIOUS`, `MALICIOUS` without store-provenance auto-whitelisting.
   - Respects Android sandbox boundaries; never claims to inspect `/data/data/<pkg>` private storage.

---

## 2. Classification & False-Positive Audit
- **Clean Release APK (`app-release.apk`):** `ScanVerdict.CLEAN`, zero hidden payloads (**PASS**).
- **EICAR Test File:** `ScanVerdict.THREAT_DETECTED` (**PASS**).
- **Corrupt / Truncated APKs:** Handled safely without crashes (`RealApkInspectionTest`: **PASS**).
- **Quarantine & Restore:** AES-256-GCM encryption + tamper detection + safe restore directory (**PASS**).
