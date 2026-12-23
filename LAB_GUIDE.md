# Lab Guide — Software Security Lab (Group 15)

Styled after the lecturer's own lab document (`pass.pdf`). Run the app
(`python3 app.py`) and work through each Lab below in your browser. The
**"Actual Results"** sub-sections are intentionally left for you to fill in —
run the experiment yourself and paste what the app actually showed you.

---

## Module 1 — Password Security (Ngô Quang Trường)

### Lab 01 — Weak Password Security

**Objectives**
Understand why password *strength* (not secrecy of the hashing algorithm)
is what determines how fast an offline attacker can recover a password, and
practice safely cracking test hashes with John the Ripper.

**Related Knowledge**
- `/etc/passwd` holds account metadata and is world-readable; the password
  field there is just `x` (a placeholder).
- `/etc/shadow` holds the actual salted hash, in the format
  `$6$rounds=5000$<salt>$<hash>` (SHA-512-crypt), and is root-only.
- John the Ripper's dictionary attack tries every word from a wordlist (here,
  Ubuntu's `/usr/share/john/password.lst`, 3,559 entries) before any slower,
  exhaustive brute-force stage.

**Experimental Scenario**
This Lab does **not** touch your real OS accounts. It creates a brand-new,
isolated hash file (format identical to a real `/etc/shadow` line) under
`data/lab01_sessions/` for four example password groups, then runs the real
`john` binary against just that file, in dictionary mode only
(`--wordlist=... --format=crypt`, capped at 20 seconds).

**Prerequisites**
`sudo apt-get install john` (see README). The page shows `john: found` /
`wordlist: ready` badges — if either shows "missing", fix that first.

**Step-by-step Instructions**
1. Open **Lab 01** in the sidebar.
2. Keep the four default passwords (or edit them) — they represent very
   weak, dictionary-word, medium-complexity, and strong-random groups.
3. Click **Run Demo (real John the Ripper)**.
4. Wait for the result table (a few seconds, up to 20s max).

**Expected Results**
The very-weak and dictionary-word passwords are cracked quickly; the
medium-complexity and strong-random ones are reported as "not cracked within
the time limit" (because they aren't in the 3,559-word dictionary — this
does **not** mean they're uncrackable, only that this specific dictionary
attack didn't find them within the time cap).

The page clearly separates **two different timings**, and you should too
when writing up results: the **total run time** (shown at the top) is for
the *whole* `john` process across all 4 password groups at once — it is
**not** the time to crack any single password. The **"Time to crack this
password"** column is measured separately, from the moment the process
started to the moment `john`'s own output reported that specific password as
cracked (captured by reading `john`'s output line-by-line as it runs, not
by dividing the total time). Never report the total run time as if it were
one password's individual crack time.

The page also reports a **run status** (`ok`, `timeout`, or `tool error`)
and the real process return code, separately from whether any password was
cracked — `john` finishing with return code 0 but zero passwords cracked
is a normal, successful run ("ok" status, legitimately no weak passwords
found), which is different from a `tool_error` (`john` itself failed —
wrong arguments, unreadable file, etc. — return code is non-zero) or a
`timeout` (the process was killed after `JOHN_TIMEOUT_SECONDS`).

**Actual Results (fill in after running)**
- Run status / return code shown: ___________________________
- Group cracked / not cracked, with each one's own **individual** crack
  time (not the total): ___________________________
- Total run time shown (for context only — state clearly it is not any one
  password's crack time): ___________________________
- Exact `john` command shown on the page: ___________________________

**Security Analysis**
Cracking speed depends on (a) whether the password is in the attacker's
wordlist/rules, and (b) how expensive the hash function is per guess. This
Lab only varies (a); Lab 02 shows how (b) — choosing Argon2id over a fast
hash — is actually the stronger, more general defense.

**Countermeasures**
Minimum length/complexity policy (`pwquality.conf`), account lockout after
repeated failed logins (PAM), and — most importantly — a slow, memory-hard
password hash (Argon2id, see Lab 02) instead of a fast general-purpose hash.

**Review Questions**
1. Why is `/etc/passwd` world-readable but `/etc/shadow` is not?
2. Why did the dictionary attack succeed on `"123456"`/`"password"` but not
   on `"xQ7mK9vL2pR4zT"`? Does "not cracked in 20 seconds" mean "uncrackable"?
3. What's the practical difference between a dictionary attack and brute
   force, in terms of time and coverage?

---

### Lab 02 — Password Hashing, Salt and Argon2id

**Objectives**
See concretely (a) why the *same* password must never produce the *same*
stored hash for two different users, (b) why plain SHA-256 is unsuitable for
password storage despite being cryptographically "secure" as a hash function,
and (c) how Argon2id's cost parameters trade off security vs. speed.

**Related Knowledge**
A salt is a random value stored *alongside* the hash (not secret) that
ensures identical passwords hash differently per user, which defeats
precomputed rainbow tables. SHA-256 is extremely fast — attacker-friendly —
by design (it's meant for integrity checks, not password storage). Argon2id
is deliberately slow and memory-hard, making large-scale guessing expensive.

**Experimental Scenario**
The app hashes one password four ways: (1) plain SHA-256 run twice (to show
it's always identical — the rainbow-table weakness), (2) SHA-256 with two
different random salts (to show salting alone changes the output), (3)
Argon2id hashed twice (self-salting — different output every time by
design), and (4) a real wall-clock timing comparison between SHA-256 and
Argon2id.

The benchmark makes the **iteration counts explicit** rather than hiding
them behind a single opaque number: SHA-256 is chained **200,000 times in a
row** (each output feeds the next input) — because a *single* SHA-256 call
takes only nanoseconds, too fast to time reliably on its own — while each
Argon2id preset is called **once** (Argon2id is slow enough to measure
directly). The page then reports **both** the total time and the
**normalized, per-single-hash time** for each algorithm (total ÷ number of
calls), and the comparison chart plots the per-hash figures side by side —
never compare SHA-256's chained *total* directly against Argon2id's
*single-call* time, that would not be apples-to-apples.

**Prerequisites** None beyond the installed Python packages.

**Step-by-step Instructions**
1. Open **Lab 02**.
2. Enter a password (default: `green`, matching the lecturer's lab).
3. Optionally enter a second "verify" password to test Argon2id's
   correct/incorrect password check.
4. Click **Run Demo**.

**Expected Results**
The two plain-SHA-256 hashes are identical; the two salted-SHA-256 hashes
differ; the two Argon2id hashes differ (even with no explicit salt input,
because Argon2id generates its own). The timing table/chart shows, for each
algorithm, the iteration/call count, the total time, and the **normalized
per-single-hash time** — Argon2id's per-hash time should be dramatically
higher than SHA-256's per-hash time.

**Actual Results (fill in after running)**
- Plain SHA-256 (run 1 vs run 2): ___________________________
- SHA-256: iterations used, total time, and **per-hash** time:
  ___________________________
- Argon2id: for each preset, calls used (always 1), total time (= per-hash
  time here), and params (time_cost/memory_cost/parallelism):
  ___________________________

**Security Analysis**
Because SHA-256 is fast, an attacker with a GPU can test billions of
candidate passwords per second against a stolen SHA-256 hash database.
Argon2id's tunable memory/time cost shrinks that rate by orders of magnitude
per correctly-configured deployment.

**Countermeasures**
Always hash passwords with a purpose-built, slow, memory-hard function
(Argon2id, scrypt, or bcrypt) — never a general-purpose fast hash like
SHA-256/MD5, even with a salt.

**Review Questions**
1. Why isn't the salt itself a secret?
2. Two users pick the password "hunter2" — why must their stored hashes
   differ?
3. Why is "SHA-256 is cryptographically secure" not the same claim as
   "SHA-256 is safe for password storage"?

---

## Module 2 — Block Cipher Modes (Nguyễn Công Thành)

### Lab 03 — Image Encryption and Pattern Leakage

**Objectives**
Visually and quantitatively demonstrate that AES-ECB leaks structural
patterns in image data, while the other 4 modes do not — using real AES
encryption across **all 5 Block Cipher Modes of Operation presented**
(ECB, CBC, CFB-128, OFB, CTR), not a simulation.

**Related Knowledge**
A BMP/PNG file has a header (dimensions, color format, etc.) and a pixel
body. This Lab **normalizes** the image first (`Image.convert("RGB")`,
stripping any alpha channel or palette) and encrypts only the resulting
**normalized RGB pixel body** (`.tobytes()`) — it never encrypts the
original BMP/PNG/JPG file as a whole, and it never hand-parses BMP byte
offsets itself (Pillow's own BMP/PNG/JPEG parser handles that). Encrypting a
file's raw header would simply break it, not "encrypt the image" in any
meaningful visual sense. **Visualizing the encrypted pixel body as a picture
does not mean the whole original file was encrypted byte-for-byte** — the
page says this explicitly in a banner above the image comparison.

**Experimental Scenario**
Upload your own BMP/PNG/JPG — including the lecturer's real `original.bmp`,
if you have it — or use the built-in generated sample image if you don't.
Uploaded images up to 900px wide are used at their exact original pixel
values (no resizing, so the exact block-repetition pattern is preserved);
only a genuinely large image is downscaled, and if so it uses nearest-
neighbor scaling (no color blending) to avoid distorting the very pattern
being measured.

Two run modes are available:
- **Mode A vs Mode B** — pick any 2 of the 5 modes to compare side by side
  (as before).
- **Compare All Modes** — runs **all 5 modes** (ECB, CBC, CFB-128, OFB, CTR)
  in one go, on the exact same image/key/IV, producing one full table and
  chart across all of them — the fastest way to get a complete, consistent
  set of numbers for the report.

For CFB, the Lab always uses **segment_size = 128 bits** (a full AES block),
i.e. **CFB-128** specifically (not CFB-8/CFB-1, which feed back a single
byte/bit at a time and behave quite differently). PKCS#7 padding is applied
**only** to ECB and CBC (true block-cipher modes); CFB-128, OFB and CTR are
stream-like and are **not** padded — their ciphertext size exactly equals
the plaintext (pixel body) size, by design, not by omission.

**Prerequisites** An image file (optional — the lecturer's `original.bmp` if
you have it, otherwise any BMP/PNG/JPG, or none at all for the built-in
sample).

**Step-by-step Instructions**
1. Open **Lab 03**.
2. Upload `original.bmp` (or any image), or leave blank for the sample.
3. Either: choose Mode A and Mode B (e.g. ECB vs CBC) and click **Run Demo
   (Mode A vs Mode B)**; or click **Compare All Modes** to run all 5 at once.
4. Leave key/IV blank for a fresh random value each run.

**Expected Results**
The ECB ciphertext visualization still shows the original shapes' outlines;
the CBC/CFB-128/OFB/CTR visualizations look like uniform noise. The
"repeated 16-byte blocks" count drops to **exactly 0** for the other 4 modes
but stays **unchanged** (identical to the original) for ECB. All 5 modes'
SHA-256 round-trip checks show MATCH (decryption recovers the exact
original pixel bytes) — a real run of this project showed a 64×64 sample
image with 765 repeated blocks before encryption: ECB kept all 765 after
encryption, while CBC/CFB-128/OFB/CTR each reduced it to 0.

**Actual Results (fill in after running "Compare All Modes")**
- Repeated blocks before → after, for each of the 5 modes: ___________________________
- PKCS#7 padding added (should be >0 for ECB/CBC, exactly 0 for CFB-128/OFB/CTR): ___________________________
- Encrypt/decrypt time for each mode: ___________________________
- SHA-256 round-trip result for each mode (should all be MATCH): ___________________________

**Security Analysis**
ECB encrypts every 16-byte block independently, so identical plaintext
blocks always produce identical ciphertext blocks — this is a
**confidentiality** failure, not an implementation bug. A bigger key
(AES-192/256) does not fix it, because the leak comes from the *mode*, not
from AES itself.

**Countermeasures**
Never use ECB for anything beyond a single random block. Use CBC (with a
random, unpredictable IV), CFB-128 (same IV requirement), OFB or CTR (both
with a never-reused IV/nonce) instead — see Lab 04 for what goes wrong if a
CTR/OFB nonce or IV *is* reused, and the processing-flow diagram at the
bottom of this page for exactly how the 5 modes differ structurally.

**Review Questions**
1. Why does ECB preserve visual patterns but the other 4 modes don't, given
   all 5 use the same underlying AES block cipher?
2. Does a successful SHA-256 round-trip check in this Lab prove the
   ciphertext wasn't tampered with in transit? (See Lab 05.)
3. If you supply the lecturer's real `original.bmp`, does the result change
   qualitatively from the built-in sample?
4. CFB-128, OFB and CTR all produce ciphertext the same size as the
   plaintext (no padding). What structurally different thing does each of
   them feed back into the next block's keystream computation (see the
   processing-flow diagram), and why does that make OFB/CTR's error
   propagation different from CFB's (see Lab 05)?

---

### Lab 04 — Keystream Reuse (CTR & OFB)

**Objectives**
Demonstrate, with real math on real ciphertexts, why reusing a (key,
nonce/IV) pair in **either CTR or OFB** mode for two different messages is
catastrophic: `C1 XOR C2 = P1 XOR P2`, computable by an attacker with **no**
knowledge of the key — and clarify precisely how the IV/nonce requirements
differ across CBC/CFB-128 (unpredictability) vs OFB/CTR (strict uniqueness).

**Related Knowledge**
CTR and OFB both turn AES into a stream cipher of the form `C = P XOR
keystream`. In CTR, `keystream = E_K(nonce || counter)`, with the counter
incrementing per block (no feedback). In OFB, `keystream` comes from a
feedback chain `O_i = E_K(O_{i-1})` seeded by the IV, **independent of
plaintext/ciphertext**. Both constructions share the same fatal weakness:
if the same keystream is reused for two different plaintexts, XORing the
two ciphertexts cancels the (identical) keystream out entirely. This is
**not** a CTR-specific quirk — it is a property of "XOR with a possibly-
repeated keystream" in general, which is why this Lab now lets you pick
either mode and runs the identical attack math against both.

This Lab also makes a point the group's original CTR-only version did not:
IV/nonce requirements are **not the same** across modes.
- **CBC / CFB-128** — the IV must be random and **unpredictable** per
  encryption. Because the IV is chained through the ciphertext, reuse alone
  is not immediately as catastrophic as in OFB/CTR, but a *predictable* IV
  can still enable chosen-plaintext attacks.
- **OFB** — the IV must be **unique**, strictly never reused with the same
  key. Reuse produces the exact keystream-reuse leak demonstrated below.
- **CTR** — the (nonce, counter) pair must be **unique** per block under a
  given key — in practice, a unique nonce per message plus an auto-
  incrementing counter. Reuse produces the same leak as OFB.

**Experimental Scenario**
Two editable example messages are encrypted under the same key, with a
dropdown to pick **CTR or OFB**, and a checkbox controlling whether the
nonce/IV is reused or freshly randomized.

**Prerequisites** None.

**Step-by-step Instructions**
1. Open **Lab 04**.
2. Edit the two messages if you like.
3. Pick a cipher mode (CTR or OFB).
4. Toggle **"reuse nonce/IV"** on, click **Run Demo**, note the result.
5. Toggle it off, click **Run Demo** again, compare.
6. Repeat steps 3–5 with the *other* cipher mode, to confirm both are
   vulnerable identically.

**Expected Results**
With the nonce reused: `C1 XOR C2` and `P1 XOR P2` are byte-identical over
their overlapping length (badge: **IDENTICAL**), and — if the attacker
additionally knows P1 in full — P2 is recoverable via **known-plaintext
recovery**. With a fresh nonce: the two XOR results are unrelated (badge:
**DIFFERENT**).

Use the term **known-plaintext recovery** precisely here, not "crib
dragging": crib dragging is the technique used when only a *guessed
fragment* of plaintext is slid across unknown positions to find where it
fits; this Lab's attacker is assumed to know P1 *in its entirety*, so no
sliding/searching is involved — they compute the keystream directly as
`C1 XOR P1` and apply it to C2.

**Length limit (important):** this recovery method only reconstructs
keystream bytes at positions where P1 actually has data. If P2 is **longer**
than P1, the page explicitly reports how many bytes could and could not be
recovered — the tail of P2 beyond P1's length cannot be reconstructed this
way, because there is no known-plaintext keystream available at those
positions. Always check and report this limit rather than assuming full
recovery.

**Actual Results (fill in after running — repeat for BOTH cipher modes)**
- Cipher mode tested: ___________________________
- Reused-nonce/IV run: IDENTICAL? ___________________________
- Distinct-nonce/IV run: DIFFERENT? ___________________________
- Recovered P2 matched the real P2? ___________________________
- Recoverable length vs. P2's actual length (note any unrecoverable tail,
  per the length-limit explanation on the page): ___________________________
- Confirm the SAME result pattern holds for the other cipher mode: ___________________________

**Security Analysis**
This is a textbook, severe confidentiality break — it requires no brute
force and no key recovery at all, only two ciphertexts under the same
(key, nonce/IV). It affects CTR and OFB identically, because both reduce to
"XOR with a keystream" — the only difference is *how* the keystream is
generated, not whether reuse is dangerous.

**Countermeasures**
Never reuse a (key, nonce/IV) pair, in either mode. Use a monotonically
increasing counter stored alongside the key, a random 96-bit nonce with a
32-bit block counter (as AES-GCM/CTR does), or simply a fresh random key per
session. For CBC/CFB-128, a fresh unpredictable IV per message is the
corresponding (slightly weaker, but still mandatory) requirement.

**Review Questions**
1. Why does `C1 XOR C2 = P1 XOR P2` hold mathematically, and why does the
   proof not actually depend on whether the keystream came from CTR's
   counter or OFB's feedback chain?
2. If the two messages have different lengths, why does this demo only
   compare their *overlapping* bytes?
3. What's the minimum an attacker needs to fully recover both plaintexts,
   if the nonce was reused and one plaintext is partially guessable?
4. Why is IV reuse in CBC generally considered less immediately catastrophic
   than IV/nonce reuse in OFB/CTR, even though none of the three should ever
   be reused on purpose?

---

## Module 3 — Secure Software Implementation (Lê Quang Thắng)

### Lab 05 — Ciphertext Tampering, Error Propagation & Integrity

**Objectives**
Distinguish **confidentiality** (hiding content), **integrity** (detecting
unauthorized changes), and **authenticity** (confirming who produced the
data) across **all 6 modes** (ECB, CBC, CFB-128, OFB, CTR, GCM) — show
concretely that the first 5 provide only confidentiality (not integrity or
authenticity), while AES-GCM provides all three — and measure, with real
numbers, exactly how a single-bit ciphertext error **propagates differently**
in each of the 5 non-authenticated modes.

**Related Knowledge**
- **ECB**: a bit error in ciphertext block `C_i` → that **whole block**
  `P_i` decrypts to garbage; no other block is affected.
- **CBC**: `P_i = D_K(C_i) XOR C_{i-1}` — a bit error in `C_i` scrambles the
  **whole block** `P_i` (AES avalanche effect through `D_K`) **and** flips
  the *exact same bit position* in the **next** block `P_{i+1}` only
  (because `C_i` also feeds into that XOR), leaving the rest of `P_{i+1}`
  untouched. No further blocks are affected.
- **CFB-128**: similar two-block propagation pattern to CBC, but through a
  different mechanism (the feedback is the previous ciphertext fed **into**
  `E_K`, not XORed with the output) — still exactly the current block fully
  garbled plus 1 bit of the next block.
- **OFB / CTR**: because the keystream is **independent of the ciphertext**,
  a bit error in `C_i` flips **exactly that one bit** in `P_i` and nothing
  else — no propagation to any other block at all.
- **GCM**: data-wise behaves like CTR (1-bit error → 1-bit plaintext change),
  but this is moot: GCM recomputes a real Authentication Tag and **refuses to
  return any plaintext at all** if the tag doesn't match — tampering is
  detected outright, regardless of how it would have propagated.

None of the 5 non-authenticated modes can tell the difference between
"legitimately decrypted" and "tampered-then-decrypted" output. A CBC/ECB
**padding error** is a format error only (the final decrypted byte, read as
a PKCS#7 pad length, happened not to be in 1..16, or the padding bytes
didn't match) — it is **not** a real authentication check, and most
single-bit tampering does **not** trigger it, so its absence proves nothing
about authenticity. CFB-128/OFB/CTR have no padding at all, so this
particular error class never applies to them.

This Lab also separates two **qualitatively different** kinds of "1 bit
wrong", which must not be conflated in the report:
1. **A bit wrong in the ciphertext, before decryption** (the "flip bit in
   ciphertext" buttons) — a genuine tampering/transmission-error scenario,
   whose consequences are **mode-dependent**, as described above.
2. **A bit wrong in the plaintext, before encryption** (the separate
   "Scenario 2" button) — this is simply a **different legitimate message**,
   not an error at all. The resulting ciphertext is different, but every
   mode decrypts it back **perfectly**, because the ciphertext is always
   self-consistent with whatever it was actually encrypted from. There is no
   "propagation" here because nothing went wrong after encryption.

**Experimental Scenario**
The app encrypts one (deliberately long, multi-block, simulated) message
under all 6 modes simultaneously (fresh random key/IV/nonces each time). You
can flip any single bit in any ciphertext (or, for GCM, the tag or nonce
too) — via a button, or by hand-editing the hex box directly — then decrypt
and compare all 6 outcomes side by side, including real measured
bit/byte/block-level statistics of how far the change propagated.

**Prerequisites** None.

**Step-by-step Instructions**
1. Open **Lab 05**, click **① Encrypt with all 6 modes**.
2. Click **② Decrypt & Verify (all six)** with nothing tampered — confirm
   all six show success (0 bits/bytes/blocks changed).
3. Pick a byte # (e.g. 16, the start of the 2nd AES block) and bit (0-7),
   click **Flip bit in CBC ciphertext**, then **② Decrypt & Verify** again.
   Read off the bits/bytes/blocks-changed statistics and the error-
   propagation chart.
4. Repeat step 3 for ECB, CFB-128, OFB and CTR at the **same** byte/bit
   position, to compare how far the error spreads in each.
5. Click **Flip bit in GCM ciphertext** (or tag, or nonce) instead, then
   **② Decrypt & Verify**. Observe GCM's outright refusal.
6. Separately, use **Scenario 2** (flip a bit in the plaintext text box
   itself, then click its own button) to confirm all 6 modes decrypt
   cleanly when the "error" is really just a different input message.

**Expected Results**
With byte 16 (start of block 2) flipped: ECB/CBC/CFB-128 show the **entire
2nd 16-byte block** garbled (CBC/CFB-128 additionally show exactly 1 bit
changed in the **3rd** block; ECB does not affect block 3 at all). OFB/CTR
show **exactly 1 bit / 1 byte / 1 block** changed, nothing more. GCM is
rejected outright with **"Authentication Failed – Tampering Detected"**
whenever the ciphertext, tag, or nonce is tampered. A real run of this
project confirmed exactly this: flipping CBC's byte 16 produced "66 bits /
17 bytes / 2 blocks" changed (16 bytes = whole block 2, +1 byte = 1 bit of
block 3); flipping ECB's byte 16 produced "1 block" changed only; flipping
OFB's or CTR's byte 16 produced exactly "1 bit / 1 byte / 1 block" changed.

**Actual Results (fill in after running)**
- ECB: bits/bytes/blocks changed after flipping byte 16: ___________________________
- CBC: bits/bytes/blocks changed after flipping byte 16: ___________________________
- CFB-128: bits/bytes/blocks changed after flipping byte 16: ___________________________
- OFB: bits/bytes/blocks changed after flipping byte 16: ___________________________
- CTR: bits/bytes/blocks changed after flipping byte 16: ___________________________
- GCM result after flipping the tag: ___________________________
- A padding error actually triggered at least once (note which mode/byte/bit): ___________________________
- Scenario 2 (plaintext flipped before encryption) result for all 6 modes: ___________________________

**Security Analysis**
"Decryption didn't throw an error" is **not** the same as "the data wasn't
tampered with." None of ECB/CBC/CFB-128/OFB/CTR gives you integrity or
authenticity — only confidentiality. A mode whose errors propagate further
(ECB/CBC/CFB garbling a whole block) is **not** thereby "more secure" than
one whose errors stay local (OFB/CTR) — the only axis that matters for
integrity is whether a mode includes real authentication (GCM), not how far
a bit error spreads. In fact OFB/CTR's localized error is itself a
weakness from an attacker's point of view: it lets them flip **precisely**
the plaintext bit they want, completely undetected.

**Countermeasures**
Always use an AEAD mode (AES-GCM, ChaCha20-Poly1305) for anything where
tampering matters — which is essentially always in a networked or
stored-data context. If a non-authenticated mode must be used, pair it with
a separate MAC computed over the ciphertext ("encrypt-then-MAC").

**Review Questions**
1. Why does flipping a bit in ciphertext block `C_i` scramble the *whole*
   block `P_i` in ECB/CBC/CFB-128, but only 1 bit of `P_i` in OFB/CTR?
2. Why is "the padding was valid" not proof that a CBC ciphertext wasn't
   tampered with — and why do CFB-128/OFB/CTR never even have this
   particular failure mode?
3. What three distinct properties does AES-GCM's Authentication Tag let the
   receiver verify?
4. Why does a bit flipped in the *plaintext before encryption* never count
   as "error propagation", while the identical bit position flipped in the
   *ciphertext before decryption* does?
5. Is a mode whose errors propagate across more blocks necessarily less
   secure than one whose errors stay local? Justify using what "security"
   means here (confidentiality vs. integrity).

The **Block Cipher Modes summary table** at the bottom of the Lab 05 page
(also reproduced in this guide's appendix topic) gives the full theoretical
comparison across all 6 modes — use it directly for the report's comparison
table (see `REPORT_OUTLINE.md`).

---

### Lab 06 — Secure Data Storage Application

**Objectives**
Compare, side by side, an intentionally **insecure** fake account-storage
design against a **secure** one, under an identical tamper test, to make the
difference between "it ran without crashing" and "it is actually secure"
concrete.

**Related Knowledge**
The insecure design in this Lab (plain SHA-256 password hash, AES-ECB with a
hardcoded key, no authentication) is used **only** as a deliberately bad
illustrative example, confined to this one module — it is never the app's
own real security mechanism (the rest of this project does not store any
real secrets this way).

**Experimental Scenario**
Registering a username/password/note simultaneously creates both an
"insecure" and a "secure" fake account with the same credentials, so you can
compare them under the exact same login and tamper-test actions.

**Prerequisites** None (works even with an ephemeral `DATA_ENCRYPTION_KEY` —
see README for why that's worth setting explicitly for a stable demo).

**Step-by-step Instructions**
1. Open **Lab 06**, fill in a username/password/note, click **Register**.
2. Click **Login & view note** — confirm both versions return the real note.
3. Click **Tamper** (flips one bit in the stored ciphertext of both
   versions).
4. Click **Login & view note** again — compare the two outcomes.

**Expected Results**
Before tampering: both versions return the real note. After tampering: the
**insecure** version silently returns a garbled note and still reports
"logged in" (no integrity check exists to catch it); the **secure** version
refuses with "Authentication Failed – Tampering Detected" and returns no
note content at all.

**Actual Results (fill in after running)**
- Insecure version after tamper: ___________________________
- Secure version after tamper: ___________________________

**Security Analysis**
The insecure design fails silently — the most dangerous kind of failure,
since nothing alerts the application or the user that the stored data was
altered. The secure design's Argon2id hashing (slow, salted) plus AES-GCM
(authenticated encryption, proper random nonce per record, no hardcoded key)
closes both the password-cracking and the silent-corruption weaknesses at
once.

**Countermeasures**
Never hardcode a production encryption key in source code; never store
plaintext passwords or a fast-hashed password; always use an AEAD cipher for
anything you decrypt and trust.

**Review Questions**
1. Why does the insecure version return *something* instead of an error
   after tampering?
2. Where does the secure version's encryption key come from, and why must it
   never be hardcoded?
3. Is AES-ECB itself "the bug" here, or is the real issue the *combination*
   of ECB + no authentication + a fixed key? Explain.
