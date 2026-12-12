# Windows Test Report (`v2.7.3`)

**Project:** BI Antivirus (`D:\BI-Antivirus`)<br>
**Version:** `2.7.3` (`APP_VERSION = "2.7.3"`)

---

## 1. Automated Regression Suite (`py run_tests.py`) — **PASS ACROSS FULL + TARGETED RUNS**
- **Full run:** `358` tests in `272.451s`; `356` passed, `1` failed, `1` errored, `0` skipped. Both non-passing cases were HKCU integration tests denied in the restricted process context.
- **Targeted rerun:** Re-ran only `test_02_hkcu_startup_disable_and_undo_restore` and `test_06_context_menu_hkcu_registration_cycle` with the approved test context; `2/2` passed. All `358` unique Windows tests therefore passed across the full and targeted runs. No product-code changes or registry ACL changes were made.
- **Current targeted regression:** `python -m unittest bi_antivirus.tests.test_v271_cross_device_compat bi_antivirus.tests.test_scanner -v`; `9/9` passed, including preservation of an existing `.bi_write_probe` user file.
- **Benchmark:** `WIN_BENCHMARK baseline_hits=3/10 v200_hits=10/10 v200_fp=0/5 speed_fps=52.0 peak_ram_mb=2.05` (observed in the current full run).

---

## 2. Packaging, Layout & Screenshot Status
- **Windows Setup EXE (`ISCC.exe`):** rebuilt successfully with Inno Setup 6.7.3; FileVersion `2.7.3.0`, ProductVersion `2.7.3`; Authenticode status **NotSigned**. Current size and SHA-256 are in `release/SHA256_MANIFEST_v2.7.3.txt`.
- **Windows Portable ZIP (`build_final_release_zip.py`):** rebuilt as v2.7.3; all `284` entries read successfully, generated root guide identifies v2.7.3, and the invalid zero-byte dashboard screenshot is excluded. Current size and SHA-256 are in `release/SHA256_MANIFEST_v2.7.3.txt`.
- **Headless Tkinter 7-Section Layout:** `WIN_UI_CHECK: version=2.7.3 geometry=1080x720 nav_buttons=7`, `SECTIONS_VERIFIED: 7 ['dashboard', 'scan', 'quarantine', 'history', 'protection', 'settings', 'about']` — **PASS**
- **Live Interactive Desktop Screenshots (`PIL.ImageGrab` / `PrintWindow`):** **BLOCKED** in non-interactive Session 0 (`OSError: screen grab failed` / `PrintWindow` all-black `((0,0),(0,0),(0,0))` without an active desktop DWM session).
