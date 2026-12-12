# Camera QR Security Scanner Test Report (`v2.7.3`)

**Project:** BI Antivirus (`D:\BI-Antivirus`)<br>
**Components:** `QrScannerScreen.kt`, `YPlaneBuffer.kt`, `QrThreatAnalyzer.kt`, `WebReputationAuditor.kt`, `QrThreatAnalyzerTest.kt`, `QrFrameBufferTest.kt`<br>
**Libraries:** `androidx.camera:camera-*` `1.3.4` (Apache-2.0) + `com.google.zxing:core:3.5.3` (Apache-2.0)

---

## 1. Camera Lifecycle & Emulator Verification
| Check | Evidence | Status |
|---|---|---|
| Camera permission requested only on QR screen / user action | `06_qr_permission_explain.png` -> `Allow Camera` -> `07_camera_system_dialog.png` | **PASS (Emulator)** |
| `Not Now` keeps app usable without camera | Tapped `Not Now` in `emu_verify_fix.py` -> `APP_CRASH_LINES: 0` | **PASS (Emulator)** |
| Camera starts only after explicit user tap & releases on Stop | `Start Scanner` -> `08_qr_scanner_active.png` (green camera dot) -> `Stop Scanner` | **PASS (Emulator)** |
| Never records/saves photos; no background camera | `ImageAnalysis` decodes YUV buffer in memory via ZXing; `unbindAll()` on stop/dispose | **PASS (Code Verified)** |
| Never auto-opens scanned links | Displays verdict, original content, destination URL, reason, evidence, recommendation | **PASS (Unit Verified)** |

---

## 2. QR Threat Analysis Unit Test Matrix (`QrThreatAnalyzerTest.kt`)
| Sample Payload | Expected Verdict | Observed Result | Status |
|---|---|---|---|
| `https://github.com/jitendersainik2006-ops/BI-Antivirus` | `SAFE` | `SAFE` | **PASS** |
| `https://unlisted-random-site-99887.org/info` | `UNKNOWN` | `UNKNOWN` | **PASS** |
| `http://promo-offer.top/claim` | `SUSPICIOUS` | `SUSPICIOUS` | **PASS** |
| `http://192.168.1.50/login-verify/update.apk` | `MALICIOUS` | `MALICIOUS` | **PASS** |
| `BI Antivirus Offline Security Note` (plain text) | `UNKNOWN` | `UNKNOWN` | **PASS** |
| `"   "` (empty / unreadable QR) | `UNKNOWN` | `UNKNOWN` | **PASS** |
| `htp://bad url with spaces` (malformed URI) | `UNKNOWN` | `UNKNOWN` | **PASS** |
| `javascript:alert(1)` (executable URI) | `MALICIOUS` | `MALICIOUS` | **PASS** |

---

## 3. Physical-Device QR Decode Status
- **Physical Camera QR Capture (printed/screen QR):** **PENDING** (emulator uses emulated camera).

## 4. Camera Frame Conversion Unit Tests
`QrFrameBufferTest.kt` verifies padded row-stride copying, pixel-stride handling with a nonzero crop rectangle, and rejection of an invalid/truncated buffer layout. These are JVM buffer-layout tests; no successful QR decode from a physical camera or an actual QR payload in the emulator is claimed. All 126 Android unit tests passed with 0 failures, errors, or skips.
