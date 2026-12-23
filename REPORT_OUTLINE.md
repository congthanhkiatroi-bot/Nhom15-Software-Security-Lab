# Report Outline — Software Security Lab (Group 15)

This is a skeleton only. **No experimental results are pre-filled** — every
`[FILL IN]` must come from a run you personally performed and screenshotted
(see `EVIDENCE_CHECKLIST.md`).

---

## 1. Introduction
- Course, lecturer, group members and roles (Thành / Trường / Thắng).
- One paragraph: this project extends the lecturer's John the Ripper lab
  into a 6-lab software-security sandbox covering password security, block
  cipher modes, and secure implementation practice.

## 2. Objectives
- State the 3 module-level learning objectives (password security; block
  cipher mode selection; authenticated vs. unauthenticated encryption) and
  the 6 lab-level objectives (copy from `LAB_GUIDE.md`, one sentence each).

## 3. Related Knowledge
- `/etc/passwd` vs `/etc/shadow`, SHA-512-crypt format (inherited from the
  lecturer's lab).
- Salting and password hashing (SHA-256 vs Argon2id).
- All **5 Block Cipher Modes of Operation** the group presented — ECB, CBC,
  CFB-128, OFB, CTR — one paragraph each (principle, IV/nonce requirement,
  padding, parallelism, error propagation), plus AES-GCM as the authenticated-
  encryption extension. Use the summary table at the end of Lab 05 /
  `LAB_GUIDE.md` as the basis for this section — restate it in your own
  words, don't just paste the table.
- Confidentiality vs. Integrity vs. Authenticity — define all three terms
  explicitly before Lab 05/06's analysis.
- IV/nonce terminology: explain why "unpredictable" (CBC/CFB-128) and
  "unique"/"never reused" (OFB/CTR/GCM) are **different** requirements, not
  interchangeable wording for the same thing.

## 4. System Architecture
- Flask blueprint-per-lab architecture (one diagram or bullet list mapping
  URL prefix → blueprint file → template).
- SQLite schema: `experiments` (generic history) and `lab06_accounts`
  (two-version comparison table) — list columns.
- Libraries used and why: PyCryptodome (AES — all 6 modes: ECB/CBC/CFB-128/
  OFB/CTR/GCM), argon2-cffi (Argon2id), passlib (SHA-512-crypt, for Python
  3.13+ compatibility), Pillow (images — pinned `>=12.0,<13.0` for Python
  3.14 compatibility, see §5), Chart.js (charts, vendored locally — no CDN
  dependency).

## 5. Experimental Environment
- OS and Python version used: [FILL IN — run `python3 --version` and
  `lsb_release -a` or `uname -a` on your own machine]
- `john` version used: [FILL IN — run `john --version`]
- Wordlist size used: [FILL IN — shown on the Lab 01 page]

## 6. Implementation
One subsection per Lab (01–06). For each: 2–3 sentences on what the module
does and which file implements it (`modules/labXX_*.py`). Mention the one
deliberate insecure-by-design exception in Lab 06 and why it's isolated to
that module only.

## 7. Experimental Results
One subsection per Lab. Insert your screenshots from `evidence/` here, each
followed by 2–4 sentences describing what the screenshot shows — **in your
own words, from your own run.**

### 7.1 Lab 01 — Weak Password Security
[FILL IN: cracked/not-cracked table from your own run, with each password's
own individual crack time (not the total run time — report both numbers
separately and label them correctly), plus the run status/return code shown]

### 7.2 Lab 02 — Password Hashing, Salt & Argon2id
[FILL IN: timing comparison from your own run — report the iteration/call
count and the normalized per-single-hash time for both SHA-256 and each
Argon2id preset; do not compare SHA-256's total chained time against
Argon2id's single-call time directly]

### 7.3 Lab 03 — Image Encryption & Pattern Leakage
[FILL IN: repeated-block counts before/after for **all 5 modes** (use the
"Compare All Modes" results), from your own run — state explicitly that
encryption was applied to the normalized RGB pixel body, not the original
file, and note whether you used the built-in sample or the lecturer's real
original.bmp. Include the padding-added figures (should be 0 for CFB-128/
OFB/CTR) and the processing-flow diagram as a figure.]

### 7.4 Lab 04 — Keystream Reuse (CTR & OFB)
[FILL IN: IDENTICAL/DIFFERENT results for **both CTR and OFB**, from your
own runs — state explicitly that the same attack and math reproduce
identically on both modes. For the known-plaintext recovery result, report
both the recovered P2 and the recoverable length vs. P2's actual length —
note explicitly if P2 was longer than P1 and therefore only partially
recoverable. Include the IV/nonce-requirements comparison table.]

### 7.5 Lab 05 — Ciphertext Tampering, Error Propagation & Integrity
[FILL IN: for each of ECB/CBC/CFB-128/OFB/CTR, the real bits/bytes/blocks-
changed figures after flipping the **same** byte/bit position — show the
chart. Report the GCM rejection message after tampering its ciphertext/tag/
nonce. Report the Scenario 2 (plaintext-flipped-before-encryption) result
showing all 6 modes decrypt cleanly, and explicitly contrast it with
Scenario 1's mode-dependent propagation. Note whether you triggered a real
CBC/ECB padding error and what it looked like.]

### 7.6 Lab 06 — Secure Data Storage Application
[FILL IN: before/after tamper comparison, from your own run]

## 7a. Block Cipher Modes — Summary Table
Reproduce the 6-mode (ECB/CBC/CFB-128/OFB/CTR/GCM) comparison table shown at
the bottom of Lab 05 (principle, IV/nonce requirement, padding, parallelism,
random access, error propagation, pattern hiding, confidentiality,
integrity/authentication, pros/cons, safe-use condition). State clearly that
this table is **theoretical** (NIST SP 800-38A/D), while Sections 7.3 and 7.5
are this group's own **experimental** measurements — do not present the two
as the same kind of evidence.

## 8. Security Analysis
Synthesize across labs (don't just repeat Section 7): e.g., "Lab 01 and 02
together show that both wordlist coverage *and* hash cost determine
real-world password-cracking resistance." "Lab 03–05 together show that
mode selection affects confidentiality (03), practical attack feasibility
under nonce misuse (04), and integrity/authenticity (05) independently —
and that AES-GCM is the only mode tested here that addresses all three."

## 9. Countermeasures
Consolidated list (bullet points are fine), one or two per Lab, copied/
adapted from `LAB_GUIDE.md`'s per-lab Countermeasures sections.

## 10. Limitations
- Lab 01's dictionary attack is capped at 20 seconds and uses only
  dictionary mode (no `--incremental`/rules) — results do not generalize to
  unlimited-time brute force.
- Lab 03 uses a synthetically generated sample image, **not** the lecturer's
  real `original.bmp` (never supplied to this build) — [note here if your
  group re-ran it with the real file, or state that this remains to be done].
- The lecturer's PDF's separate "Hydra" assignment (live network-service
  password attacks) is out of scope for this build — confirm with your
  lecturer how your group should handle it.
- This project targets coursework/learning use (localhost only, fake data)
  and is not a production-hardened application (e.g., no rate limiting on
  the web routes themselves, no HTTPS).

## 11. Conclusion
One paragraph tying the 6 labs back to the course's broader themes:
practical cryptographic pitfalls are usually about mode/parameter choice and
missing authentication, not about the underlying cipher being "weak."

## 12. References
- Course lecture slides / lecturer's lab document (`pass.pdf`).
- NIST SP 800-38A (block cipher modes of operation).
- FIPS 197 (AES).
- RFC 9106 (Argon2).
- PyCryptodome, argon2-cffi, passlib, Pillow, Flask, Chart.js documentation
  (link whichever you actually consulted).

## 13. Member Contributions
| Member | Module(s) | Contribution |
|---|---|---|
| Nguyễn Công Thành | Module 2 (Lab 03, 04) | [FILL IN] |
| Ngô Quang Trường | Module 1 (Lab 01, 02) | [FILL IN] |
| Lê Quang Thắng | Module 3 (Lab 05, 06) | [FILL IN] |
