# AI Usage Disclosure

This project's source code, templates, documentation, and test suite were
drafted with AI assistance (Claude). This file states plainly what that
means in practice, so the group can honestly describe the AI's role to the
lecturer and knows exactly what still needs the group's own verification.

## What the AI did
- Wrote all Python modules (`modules/*.py`), Flask routes (`app.py`),
  HTML templates (`templates/*.html`), and CSS/JS (`static/`).
- Wrote the pytest test suite (`tests/`) and **ran it** — all 48 tests pass
  in the build environment (see "What was actually tested" below).
- Installed and integrated the real `john` (John the Ripper) binary and a
  real wordlist, and tested Lab 01 against it with real subprocess calls.
- Live-tested all 6 Labs end-to-end via real HTTP requests to a running
  Flask dev server (not just by reading the code) — including running Lab
  01's actual John the Ripper cracking, Lab 03's actual AES image encryption,
  Lab 04's actual CTR nonce-reuse math, Lab 05's actual ciphertext-tampering/
  decrypt cycle, and Lab 06's actual register/login/tamper cycle.
- Found and fixed three real bugs during this testing (a byte-vs-character
  diffing bug in Lab 05's tamper visualization, a duplicate HTML form-field
  name clash in Lab 05's template, and an incorrect-length-mismatch bug in
  Lab 04's nonce-reuse comparison) — all three were caught by actually
  running the app and observing wrong output, not just by code review.
- Wrote this documentation set (`README.md`, `LAB_GUIDE.md`,
  `EVIDENCE_CHECKLIST.md`, `REPORT_OUTLINE.md`, this file).

## What was actually tested (and how)
- **Automated**: `python3 -m pytest tests/ -v` — 48/48 passed in this build
  environment (Ubuntu, Python 3.13). This covers: known-answer cryptography
  tests against published FIPS-197 / NIST SP 800-38A test vectors; PKCS#7
  padding edge cases; AES-GCM round-trip and tamper-rejection; the ECB
  pattern-leakage and CTR nonce-reuse properties themselves (as unit-level
  properties, independent of the UI); password hashing correctness
  (SHA-512-crypt, SHA-256, Argon2id); a real John the Ripper run (this
  specific test auto-skips, rather than failing, on a machine without
  `john`/the wordlist installed); and Flask route-level smoke tests
  exercising the real POST flows for Labs 02, 04, 05, and 06.
- **Manual/live HTTP testing**: every one of the 6 Labs, the Dashboard, the
  Experiment History page, and the CSV/JSON export endpoints were exercised
  with real requests against a running `python3 app.py` server during
  development, with the actual HTML responses inspected for correctness —
  not assumed from reading the code.
- **Visual check**: screenshots of the Dashboard and three Labs were taken
  in a headless browser and inspected — the dark "Cybersecurity Dashboard"
  theme renders without layout or console errors.

## Block Cipher Modes upgrade (this build)
Following the group's own request to fully cover all 5 Block Cipher Modes of
Operation they presented (ECB, CBC, CFB-128, OFB, CTR — with GCM kept as the
authenticated-encryption extension), the AI:
- Extended `modules/crypto_utils.py` with `aes_cfb_encrypt/decrypt` (segment
  size 128 bits, i.e. CFB-128 specifically) and `aes_ofb_encrypt/decrypt`,
  and verified BOTH against the **published NIST SP 800-38A test vectors**
  (sections F.3.13 and F.4.1 for AES-128) byte-for-byte before using them
  anywhere else — see `tests/test_crypto_utils.py::test_aes128_cfb128_nist_f3_13`
  and `::test_aes128_ofb_nist_f4_1`.
- Rewrote Lab 03 to run all 5 modes (added a "Compare All Modes" feature) and
  verified, via a real HTTP POST to the running app, that a 64×64 test image
  with 765 repeated 16-byte blocks kept all 765 after ECB encryption while
  CBC/CFB-128/OFB/CTR each reduced it to exactly 0 — this exact ECB-vs-others
  split is asserted in `tests/test_routes.py::test_lab03_compare_all_modes_runs_all_five_with_correct_pattern_leakage`.
- Extended Lab 04 to let the user pick CTR *or* OFB and verified, via direct
  Python calls to `crypto_utils`, that IV/nonce reuse produces the identical
  `C1 XOR C2 = P1 XOR P2` leak on OFB as it does on CTR (not merely asserted
  in prose) — see `test_ofb_iv_reuse_leaks_plaintext_xor_like_ctr`.
- Rewrote Lab 05 to encrypt one long, multi-block message under all 6 modes
  and measure **real** bit/byte/block-level error propagation after a
  ciphertext bit-flip. This was verified by actual HTTP requests against the
  running server, not just code review: flipping CBC's byte 16 produced
  "66 bits / 17 bytes / 2 blocks" changed (exactly 1 full garbled block +
  1 bit of the next block, as CBC's theory predicts); the identical flip on
  ECB produced "1 block" changed only (no propagation to the next block);
  the identical flip on OFB and on CTR each produced exactly "1 bit / 1 byte
  / 1 block" changed. These exact real numbers are what
  `tests/test_routes.py::test_lab05_cbc_error_propagates_to_next_block_only`
  and `::test_lab05_ctr_and_ofb_error_stays_in_single_bit` assert.
- Added a second, distinct experiment to Lab 05 ("Scenario 2") that flips a
  bit in the **plaintext before encryption** (re-encrypting from scratch)
  rather than the ciphertext, and verified all 6 modes decrypt this cleanly
  with zero errors — confirming this is genuinely a different kind of "1 bit
  wrong" than ciphertext tampering, not merely asserted in the UI copy.
- Added the 6-mode theoretical summary table (`crypto_utils.MODE_REGISTRY`),
  rendered at the bottom of Lab 05, and labeled it explicitly as theoretical
  (not this run's measurements) to avoid conflating the two kinds of claim.
- Updated `requirements.txt` to `Pillow>=12.0,<13.0` and `pytest>=9.0,<10.0`
  per the group's own report that `Pillow==10.4.0` fails to compile on their
  Python 3.14 (Ubuntu/WSL2) environment, and that this range installed
  cleanly there with all tests passing.
- Ran the **full** `pytest tests/ -v` suite after every module change in
  this build (not just at the end) — final count: 48/48 passed. See
  `CHANGELOG.md` for the itemized list of every file touched.

## What the AI did **not** do, and what your group must still do yourselves
- **Run this on your own machine** (Ubuntu, or Windows+WSL as specified) and
  confirm it still works in *your* environment — package versions, OS
  quirks, and `john`'s exact behavior can differ from this build sandbox.
- **Supply and test with the lecturer's real `original.bmp`** for Lab 03 —
  this build only had a synthetically generated placeholder image available,
  since the real file was never provided to this session. Re-run Lab 03 with
  the real file before using its output in your report, if faithfulness to
  the lecturer's exact original material matters for grading.
- **Personally run every Lab and capture your own screenshots** for the
  report (see `EVIDENCE_CHECKLIST.md`) — the numbers in this build's test
  run (timings, specific hash values, cracked passwords) are real but are
  *this run's* numbers, not a substitute for your own.
- **Fill in every `[FILL IN]`** in `REPORT_OUTLINE.md` — no experimental
  result, timing, or conclusion was pre-written there; they must come from
  your own execution.
- **Decide how to handle the Hydra assignment** mentioned in the lecturer's
  `pass.pdf` — it is explicitly out of scope for this build (see README,
  §7) and needs your own confirmation with the lecturer on whether/how it
  should be completed separately.
- **Understand the code well enough to defend it orally** — the code was
  deliberately kept at an understandable, commented, university-course
  level (no unnecessary abstraction), specifically so your group can walk
  through it and answer questions about how/why each Lab works. Read
  through `modules/*.py` yourselves before presenting; don't just read this
  disclosure and assume you don't need to.
- **Re-verify security claims independently** if this matters for grading —
  e.g., check the NIST SP 800-38A / FIPS-197 test vectors in
  `tests/test_crypto_utils.py` against the actual standards documents
  yourselves, rather than trusting this disclosure alone.

## Honesty note
Per the project's own requirement, nothing in this codebase claims a test
passed, or a security property holds, without that claim being backed by an
actual run performed during this build. Where something could not be tested
in this environment (e.g., behavior on a specific Windows+WSL setup), that
limitation is stated above rather than glossed over.
