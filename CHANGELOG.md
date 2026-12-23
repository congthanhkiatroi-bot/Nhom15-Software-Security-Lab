# CHANGELOG — Block Cipher Modes upgrade

This upgrade extends the project to fully cover all **5 Block Cipher Modes
of Operation** the group presented (ECB, CBC, CFB-128, OFB, CTR), keeping
AES-GCM as the authenticated-encryption extension. It is a **direct upgrade**
of the existing source — the 3 modules, 6 Labs, Cybersecurity Dashboard UI
design, database schema, and all previously-working functionality are
unchanged. No working feature was removed.

## Files edited

| File | What changed |
|---|---|
| `modules/crypto_utils.py` | Added `aes_cfb_encrypt`/`aes_cfb_decrypt` (segment_size=128, i.e. CFB-128), `aes_ofb_encrypt`/`aes_ofb_decrypt`, `flip_bit()` (generic bit-flip helper, replacing the Lab-05-local version), `count_differing_blocks()`, and `MODE_REGISTRY`/`MODE_ORDER` (the 6-mode theoretical summary table data). |
| `modules/lab03_image_encryption.py` | `MODES` expanded from `["ecb","cbc","ctr"]` to `["ecb","cbc","cfb","ofb","ctr"]`. Added a `run_mode` ("pair" vs "all") branch and `_load_source_image()` helper; "Compare All Modes" runs all 5 modes on the same image/key/IV in one request. |
| `templates/lab03.html` | Added the "Compare All Modes" button and its full result section (image grid, measurements table for all 5 modes, comparison chart), and a new "Processing-flow diagram" card (5-row visual diagram of ECB/CBC/CFB-128/OFB/CTR). |
| `modules/lab04_ctr_nonce.py` | Renamed conceptually to "Keystream Reuse (CTR & OFB)". Added `CIPHER_MODES = ["ctr","ofb"]`, a `cipher_mode` form field, and an `_encrypt()` dispatcher so the exact same keystream-reuse attack math now runs against either CTR or OFB. |
| `templates/lab04.html` | Added the cipher-mode dropdown, generalized all CTR-specific labels, and added the "IV vs nonce+counter" comparison table (CBC/CFB vs OFB vs CTR requirements). |
| `modules/lab05_integrity.py` | Fully rewritten. `ALL_MODES` expanded from `["cbc","ctr","gcm"]` to all 6 modes. Added `_encrypt_all()`/`_decrypt_one()` (generic per-mode dispatch), a default **long, multi-block** message (previously short/single-block), real bit/byte/block-level error-propagation statistics (`cu.hamming_distance` + new `cu.count_differing_blocks`), and a new `flip_plaintext` action implementing "Scenario 2" (bit flipped in the plaintext before encryption, contrasted with ciphertext tampering). |
| `templates/lab05.html` | Fully rewritten: loop-driven 6-mode ciphertext/IV/tag editor, 6-mode decrypt-result cards with propagation stats, a real error-propagation bar chart, the Scenario 2 result card, and the 6-mode theoretical summary table at the bottom of the page. |
| `static/css/style.css` | Added `.flowdiag`/`.flowrow`/`.fbox`/`.fop`/`.farrow`/`.fnote` (processing-flow diagrams) and `.eprow`/`.epblock` (unused placeholder classes kept for any future per-block visual, harmless if unused). |
| `requirements.txt` | `Pillow==10.4.0` → `Pillow>=12.0,<13.0`; `pytest==8.3.3` → `pytest>=9.0,<10.0` (both ranges verified by the group on Python 3.14/WSL2, and by this build on Python 3.13). No other dependency changed. |
| `tests/test_crypto_utils.py` | Added CFB-128 and OFB NIST SP 800-38A test-vector tests, a no-unnecessary-padding test, an OFB-IV-reuse-leaks-XOR test, `count_differing_blocks`/`flip_bit` unit tests, and a `MODE_REGISTRY` completeness test. |
| `tests/test_routes.py` | Added an OFB keystream-reuse route test; added a Lab 03 "Compare All Modes" route test (asserts ECB keeps its repeated-block count and the other 4 modes drop to 0); **rewrote** the 3 pre-existing Lab 05 route tests for the new 6-mode field names (`{mode}_ct_hex`/`{mode}_iv_hex`/`gcm_tag_hex`, action format `flip:<mode>:<field>`) and added 4 new Lab 05 tests (CBC 2-block propagation, CTR/OFB single-bit propagation, padding-error-vs-auth-failure distinction, plaintext-flip-is-clean-on-all-modes). |
| `README.md`, `LAB_GUIDE.md`, `EVIDENCE_CHECKLIST.md`, `REPORT_OUTLINE.md`, `AI_USAGE.md` | Updated throughout for the 5/6-mode scope, the Python 3.14 dependency note, and the new Lab 03/04/05 features (see each file's own diff / updated sections). |
| `CHANGELOG.md` | New file (this one). |

No file was removed. `modules/lab01_password_security.py`, `modules/lab02_password_hashing.py`, `modules/lab06_secure_storage.py`, `modules/hashing_utils.py`, `modules/john_runner.py`, `modules/image_utils.py`, `modules/db.py`, `config.py`, `app.py`, and their templates are **unchanged** in this upgrade, per the group's explicit instruction to leave Labs 01/02/06 untouched.

## Functionality added
- **Lab 03**: CFB-128 and OFB support; "Compare All Modes" (all 5 modes in one run); a visual processing-flow diagram explaining the structural difference between the 5 modes. `original.bmp` upload support (from the previous build) is unchanged and still works with the new modes.
- **Lab 04**: the keystream-reuse attack (previously CTR-only) now also runs against OFB, with a mode selector; a new IV/nonce-requirements comparison table (CBC/CFB vs OFB vs CTR).
- **Lab 05**: all 6 modes (previously 3: CBC/CTR/GCM) encrypted and tamper-tested together; real measured bit/byte/16-byte-block error-propagation statistics and a comparison chart; a clean separation between "padding error" and "authentication failure"; a new "Scenario 2" experiment distinguishing plaintext-before-encryption errors (no propagation, by construction) from ciphertext-before-decryption errors (mode-dependent propagation); a 6-mode theoretical summary table (principle, IV/nonce requirement, padding, parallelism, random access, error propagation, pattern hiding, confidentiality, integrity/authentication, pros/cons, safe-use condition).

## Dependencies changed
- `Pillow`: `==10.4.0` → `>=12.0,<13.0` (10.4.0 fails to compile on Python 3.14; this range is what the group verified working on their own Ubuntu/WSL2 + Python 3.14 machine, and what this build verified on Python 3.13 with Pillow 13.0.0 installed — a version just outside the pinned upper bound but with no API differences affecting this project's usage).
- `pytest`: `==8.3.3` → `>=9.0,<10.0` (likewise, for the same Python 3.14 compatibility reason the group reported).
- No new third-party package was added. PyCryptodome's `AES.MODE_CFB` and `AES.MODE_OFB` (used for the new modes) were already available in the already-pinned `pycryptodome==3.21.0` — no version bump needed there.

## Test cases added
48 tests total now pass (`python3 -m pytest tests/ -v`), up from 35 before this upgrade:
- `test_aes128_cfb128_nist_f3_13`, `test_aes128_ofb_nist_f4_1` — CFB-128/OFB verified against NIST SP 800-38A §F.3.13/F.4.1 published test vectors.
- `test_cfb_and_ofb_do_not_need_padding_and_preserve_exact_length` — stream-like modes never padded.
- `test_ofb_iv_reuse_leaks_plaintext_xor_like_ctr` — OFB IV reuse produces the same `C1⊕C2=P1⊕P2` leak as CTR.
- `test_count_differing_blocks`, `test_flip_bit_validates_range` — new crypto_utils helpers.
- `test_mode_registry_covers_all_six_modes` — the 6-mode summary table has every required field for every mode.
- `test_lab04_ofb_mode_reuse_also_leaks_identical_xor` — Lab 04's OFB option, via a real HTTP POST.
- `test_lab03_compare_all_modes_runs_all_five_with_correct_pattern_leakage` — Lab 03's "Compare All Modes", via a real HTTP POST with a real in-memory BMP, asserting ECB keeps its repeated-block count while the other 4 modes drop to 0.
- `test_lab05_cbc_error_propagates_to_next_block_only`, `test_lab05_ctr_and_ofb_error_stays_in_single_bit` — real, measured error-propagation assertions (not just that *some* error occurred).
- `test_lab05_padding_error_distinguished_from_auth_failure` — a genuine padding error is triggered and shown distinctly from GCM's authentication failure.
- `test_lab05_flip_plaintext_before_encryption_is_clean_on_all_modes` — Scenario 2 decrypts cleanly on all 6 modes.
- The 3 pre-existing Lab 05 tests (`test_lab05_full_tamper_flow`, `test_lab05_escapes_html_special_characters_in_byte_diff`, `test_lab05_rejects_invalid_byte_bit_indices_without_crashing`) were **rewritten**, not deleted, to use the new 6-mode field names — nothing was removed to make tests pass.

## Updating from the previous version (no data loss)

If you already have the previous (3-mode) version set up with a working
`venv` and a populated `data/experiments.sqlite3`, update in place:

1. **Do not delete your `venv/` or `.env`.** Both are reused as-is.
2. Replace the project's source files with this upgraded version (overwrite
   `app.py`, `config.py`, `modules/`, `templates/`, `static/`,
   `requirements.txt`, `tests/`, and the `.md` docs) — **do not** overwrite
   or delete your existing `data/` folder (this is where
   `experiments.sqlite3` and any Lab 01 session files live) or your `.env`.
3. Activate your existing virtual environment and re-install dependencies
   (this only needs to touch Pillow and pytest, since nothing else changed):
   ```bash
   source venv/bin/activate          # Windows: venv\Scripts\activate
   pip install -r requirements.txt
   ```
4. Restart the app: `python3 app.py`. Your existing experiment history and
   Lab 06 accounts are untouched — the SQLite schema did not change (no
   migration needed), and `.env`'s `DATA_ENCRYPTION_KEY`/`FLASK_SECRET_KEY`
   are read exactly as before.
5. Re-run the test suite to confirm the upgrade: `python3 -m pytest tests/ -v`
   (expect 48/48 passing).

No manual data migration step is required — the only files that changed are
Python/template/CSS source and documentation, none of which touch the
`data/` folder's contents or your `.env`.
