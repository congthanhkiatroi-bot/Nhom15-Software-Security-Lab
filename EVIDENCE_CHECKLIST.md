# Evidence Checklist — what to run, what to screenshot, where it goes

For each row: do the step, take the screenshot at the point described, save
it with the suggested filename under `evidence/`, and use it in the report
section named.

## Lab 01 — Weak Password Security

| # | Step | Screenshot at | Suggested filename | Proves | Report section |
|---|---|---|---|---|---|
| 1 | Open Lab 01, confirm `john: found` / `wordlist: ready` badges | Top of page | `lab01_01_badges.png` | Environment is correctly set up | Experimental Environment |
| 2 | Click Run Demo with default 4 password groups | Result table + chart visible, including the **run status** badge and **per-password "Time to crack"** column (distinct from the total run time note above the table) | `lab01_02_result.png` | Real cracking vs. non-cracking split, each password's **own** crack time — never the total run time mislabeled as one password's time | Experimental Results |
| 3 | Scroll to "Command used" line | Full command + hash file path visible | `lab01_03_command.png` | This is a real `john` invocation, not a canned result | Implementation / Experimental Results |

## Lab 02 — Password Hashing, Salt & Argon2id

| # | Step | Screenshot at | Suggested filename | Proves | Report section |
|---|---|---|---|---|---|
| 1 | Run Demo with password `green` | SHA-256 (plain) section: both hashes shown identical | `lab02_01_sha256_plain.png` | Fast hash alone is rainbow-table-vulnerable | Experimental Results |
| 2 | Same run | SHA-256 (salted) section: two different hashes shown | `lab02_02_sha256_salted.png` | Salting changes output even for identical input | Experimental Results |
| 3 | Same run | Argon2id section: two different hash strings | `lab02_03_argon2.png` | Argon2id self-salts; no 2 hashes are ever equal | Experimental Results |
| 4 | Same run | Timing table showing iteration/call counts AND the normalized **per-single-hash** time for both SHA-256 and each Argon2id preset, plus the comparison chart | `lab02_04_timing.png` | Real measured cost comparison, on a fair (per-operation) basis rather than mismatched totals | Performance Benchmark |

## Lab 03 — Image Encryption & Pattern Leakage

| # | Step | Screenshot at | Suggested filename | Proves | Report section |
|---|---|---|---|---|---|
| 1 | Run Demo, Mode A = ECB, Mode B = CBC, built-in sample image | Image grid (Original / ECB / CBC), including the banner noting encryption applies only to the normalized RGB pixel body | `lab03_01_images.png` | ECB visibly leaks shapes; CBC doesn't | Experimental Results |
| 2 | Click **Compare All Modes** (same image/key/IV) | Full image grid for all 5 modes (ECB/CBC/CFB-128/OFB/CTR) + the "Full measurements — all 5 modes" table + chart | `lab03_02_compare_all.png` | All 5 modes covered at once, consistently, with padding/size/timing per mode | Experimental Results |
| 3 | **If your lecturer gave `original.bmp`**, upload that exact file and run **Compare All Modes** | Image grid with the real file, page confirming the uploaded filename and exact dimensions | `lab03_03_real_bmp.png` | Reproduces the lecturer's exact original material at its exact pixel values (no resizing distortion for files ≤900px wide) | Experimental Results |
| 4 | Scroll to the "Processing-flow diagram" card | The 5-row diagram (ECB/CBC/CFB-128/OFB/CTR) | `lab03_04_flow_diagram.png` | Visual explanation of the structural difference driving every result above | Theoretical Background |

## Lab 04 — Keystream Reuse (CTR & OFB)

| # | Step | Screenshot at | Suggested filename | Proves | Report section |
|---|---|---|---|---|---|
| 1 | Cipher mode = CTR, check "reuse nonce/IV", Run Demo | Result card showing **IDENTICAL** badge | `lab04_01_ctr_reused.png` | C1⊕C2 = P1⊕P2 when nonce is reused (CTR) | Experimental Results |
| 2 | Cipher mode = CTR, uncheck "reuse nonce/IV", Run Demo again | Result card showing **DIFFERENT** badge | `lab04_02_ctr_distinct.png` | No leak when nonce is fresh each time (CTR) | Experimental Results |
| 3 | Cipher mode = **OFB**, check "reuse nonce/IV", Run Demo | Result card showing **IDENTICAL** badge, with "AES-OFB" in the output table | `lab04_03_ofb_reused.png` | The identical attack reproduced on OFB — proves it is not CTR-specific | Experimental Results |
| 4 | From a CTR reused-nonce run, use two messages of **different lengths** | "Known-plaintext recovery of P2" card, including the length-limit box | `lab04_04_recovered.png` | Full/partial plaintext recovery via known-plaintext recovery, with the recoverable-vs-total length explicitly shown | Security Analysis |
| 5 | Scroll to the "IV vs nonce+counter" table | The 3-row comparison table (CBC/CFB, OFB, CTR) | `lab04_05_iv_requirements.png` | Shows the IV/nonce requirement is NOT the same across modes | Theoretical Background |

## Lab 05 — Ciphertext Tampering, Error Propagation & Integrity

| # | Step | Screenshot at | Suggested filename | Proves | Report section |
|---|---|---|---|---|---|
| 1 | Encrypt, then Decrypt & Verify with nothing tampered | All 6 result cards showing success (0 bits/bytes/blocks changed) | `lab05_01_clean.png` | Baseline: all six modes work correctly when untouched | Experimental Results |
| 2 | Flip bit in CBC ciphertext at byte 16, Decrypt & Verify | CBC card showing the byte-diff highlight + the "N bits / N bytes / N blocks different" line | `lab05_02_cbc_tamper.png` | CBC "succeeds" but silently returns garbled data; whole block 2 + 1 bit of block 3 affected | Experimental Results |
| 3 | At the **same** byte/bit, flip ECB, then OFB, then CTR ciphertext (repeat Decrypt & Verify each time) | Three cards side by side (or three screenshots) showing ECB = 1 block changed, OFB/CTR = 1 bit/1 byte/1 block changed | `lab05_03_propagation_compare.png` | Quantified, real difference in error propagation across modes | Experimental Results |
| 4 | Flip bit in GCM tag (or ciphertext), Decrypt & Verify | GCM card showing "Authentication Failed – Tampering Detected" | `lab05_04_gcm_reject.png` | GCM is the only mode that detects tampering | Experimental Results |
| 5 | Repeatedly flip the **last byte** of CBC ciphertext (different bits) until a padding error appears | CBC card showing "Padding error" + "FORMAT error only" note | `lab05_05_padding_error.png` | Padding error is a distinct, non-integrity failure mode | Experimental Results |
| 6 | Use **Scenario 2** (flip a bit in the plaintext box, not any ciphertext), submit | All 6 mini-cards showing "clean decrypt", plus the "differs from the original... by exactly 1 bit" banner | `lab05_06_plaintext_flip.png` | Plaintext-before-encryption errors do NOT propagate — contrast with steps 2–4 | Security Analysis |
| 7 | Scroll to the error-propagation chart (after step 2 or 3) | The bar chart of bits-changed per mode | `lab05_07_chart.png` | Visual summary of the real propagation measurements | Experimental Results |
| 8 | Scroll to the "Block Cipher Modes — summary table" at the bottom | Full 6-column comparison table | `lab05_08_summary_table.png` | Complete theoretical comparison across all 6 modes, for the report's comparison table | Theoretical Background |
| 9 | Try an invalid byte index (e.g. a number far beyond the ciphertext length) in the "flip bit" fields | Clean error message, no server crash/stack trace | `lab05_09_bad_index.png` | Backend input validation (byte/bit index) works, not just the UI's own limits | Testing |

## Lab 06 — Secure Data Storage Application

| # | Step | Screenshot at | Suggested filename | Proves | Report section |
|---|---|---|---|---|---|
| 1 | Register a test account **using fake/made-up credentials only** (per the warning on the page) | Both "insecure"/"secure" rows appear in the accounts table | `lab06_01_register.png` | Parallel accounts created identically | Experimental Results |
| 2 | Login (before tamper) | Both result cards show the real note | `lab06_02_login_ok.png` | Both versions work correctly before tampering | Experimental Results |
| 3 | Tamper, then Login again | Insecure card: garbled note, "logged in"; Secure card: Authentication Failed | `lab06_03_after_tamper.png` | Before-vs-after security comparison — the whole point of Lab 06 | Before vs After Comparison |

## Cross-cutting

| # | Step | Screenshot at | Suggested filename | Proves | Report section |
|---|---|---|---|---|---|
| 1 | Open `/history` after running all 6 Labs at least once | Full experiment history table | `history_01_all.png` | Every experiment is logged with real inputs/outputs | Experimental Results / Appendix |
| 2 | Click Export → CSV (or JSON) | Downloaded file open in a text editor/Excel | `history_02_export.png` | Reproducible raw data backing the report's tables | Appendix |
| 3 | Run `python3 -m pytest tests/ -v` in a terminal | Full passing output | `tests_01_pytest.png` | Automated correctness tests actually pass | Implementation / Testing |
| 4 | Generate your own `DATA_ENCRYPTION_KEY` with the command in `README.md`/`.env.example`, set it in `.env`, restart the app, open Lab 06 | No warning banner shown (key accepted) | `env_01_key_setup.png` | A properly generated, correctly-sized key is in use, not the ephemeral fallback | Experimental Environment |

**Reminder:** every screenshot should show real numbers that came from your
own run — don't copy numbers from this checklist or from someone else's
screenshot into your report. If a run's timing differs from a labmate's run
(normal — depends on CPU load), use your own.
