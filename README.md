# Nhom15 Software Security Lab

**Group 15 — Information Security — HCMUTE**
Nguyễn Công Thành (leader) · Ngô Quang Trường · Lê Quang Thắng

A local Flask web app with **6 hands-on labs** across 3 modules:

| Module | Owner | Labs |
|---|---|---|
| 1 — Password Security | Ngô Quang Trường | Lab 01 (Weak Password Security), Lab 02 (Hashing, Salt & Argon2id) |
| 2 — Block Cipher Modes | Nguyễn Công Thành | Lab 03 (Image Encryption — ECB/CBC/CFB-128/OFB/CTR + Compare All Modes), Lab 04 (Keystream Reuse — CTR & OFB) |
| 3 — Secure Implementation | Lê Quang Thắng | Lab 05 (Ciphertext Tampering & Error Propagation — all 6 modes incl. GCM), Lab 06 (Secure Data Storage) |

This build fully covers all **5 Block Cipher Modes of Operation** the group
presented (ECB, CBC, CFB-128, OFB, CTR), with AES-GCM kept as the authenticated-
encryption extension. See `CHANGELOG.md` for exactly what changed from the
previous (3-mode) version and how to update without losing data.

Every number shown on the pages (crack times, hashing times, Hamming distances,
repeated-block counts, SHA-256 digests, Authentication Tags) is **computed live
by the program**, nothing is pre-written. The app only talks to `127.0.0.1`,
never touches your real OS user accounts, and uses only fake/simulated
accounts and data created by the app itself.

> ⚠️ **Run this only on your own machine / VM, for coursework.** Lab 01 shells
> out to the real `john` (John the Ripper) binary against files it creates
> itself under `data/lab01_sessions/` — it never reads `/etc/shadow` or any
> real system file.

---

## 1. Requirements

- Python 3.9–3.14 (verified by the group on Ubuntu/WSL2 + Python 3.14, and in
  the build environment on Python 3.13; see note below about `requirements.txt`)
- Ubuntu/Debian, or Windows + WSL (Ubuntu). Plain Windows works for everything
  **except Lab 01**, which needs the `john` package (Linux/WSL only).
- `pip`, and ideally a virtual environment (`venv`)

> **Python 3.14 note:** `Pillow==10.4.0` (the version originally pinned here)
> fails to compile on Python 3.14. `requirements.txt` now pins
> `Pillow>=12.0,<13.0` and `pytest>=9.0,<10.0` instead — ranges the group has
> verified install and pass all tests cleanly on Python 3.14 (WSL2) as well
> as on the build environment's Python 3.13. If you already have a working
> `venv` from the previous version, just re-run `pip install -r
> requirements.txt` inside it (see `CHANGELOG.md` §"Updating from the
> previous version" for the exact upgrade steps that do not lose any data).

## 2. Setup

```bash
# 1) clone / unzip this project, then from its root folder:
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate

# 2) install Python dependencies
pip install -r requirements.txt

# 3) (Ubuntu / WSL only) install the real John the Ripper for Lab 01
sudo apt-get update
sudo apt-get install -y john

# 4) copy the example environment file and (optionally) edit it
cp .env.example .env
```

`python3 --version` on this build environment showed Python 3.13, which
removed the standard-library `crypt` module (PEP 594). This project uses
`passlib` instead, which works the same on any Python 3.9+ — you do **not**
need to do anything extra for this.

### `.env` — what it configures

| Variable | Purpose | Required? |
|---|---|---|
| `FLASK_SECRET_KEY` | Signs Flask's session cookie. **Not** used for any crypto Lab. | No — a default is used if absent (fine for local coursework use) |
| `FLASK_DEBUG` | `1` to enable Flask's debugger/auto-reload while developing | No (default `0`) |
| `FLASK_PORT` | Port the dev server listens on | No (default `5000`) |
| `JOHN_PATH` | Explicit path to the `john` binary, if auto-discovery fails | No |
| `DATA_ENCRYPTION_KEY` | 64 hex chars (32 bytes) — AES-256 key used **only** by Lab 06's "secure" storage path | No, but recommended — see below |

If `DATA_ENCRYPTION_KEY` is left empty, the app generates a random key **in
memory** at every startup and shows a yellow warning banner on the Lab 06
page. That's fine for a single demo session, but every restart invalidates
previously "secure"-stored notes (they'll fail to decrypt — which is itself
expected behavior, not a bug). To get a stable key:

```bash
python3 -c "import os; print(os.urandom(32).hex())"
# paste the 64-hex-character output into .env as DATA_ENCRYPTION_KEY=...
```

## 3. Running the app

```bash
python3 app.py
```

Then open **http://127.0.0.1:5000** (or whichever `FLASK_PORT` you set) in a
browser. The sidebar lists the Dashboard, all 6 Labs grouped by module, and
an Experiment History page.

## 4. Project layout

```
Nhom15_SoftwareSecurityLab/
├── app.py                  # Flask app factory, Dashboard + History routes
├── config.py                # .env-driven configuration
├── requirements.txt
├── .env.example
├── modules/                 # one file per Lab + shared helpers
│   ├── db.py                 # SQLite: experiment history + lab06 accounts
│   ├── crypto_utils.py        # AES ECB/CBC/CFB-128/OFB/CTR/GCM, PKCS7, mode registry (PyCryptodome)
│   ├── hashing_utils.py       # SHA-512-crypt (passlib), SHA-256, Argon2id
│   ├── john_runner.py          # real John the Ripper subprocess integration
│   ├── image_utils.py          # Pillow helpers for Lab 03
│   ├── lab01_password_security.py
│   ├── lab02_password_hashing.py
│   ├── lab03_image_encryption.py
│   ├── lab04_ctr_nonce.py
│   ├── lab05_integrity.py
│   └── lab06_secure_storage.py
├── templates/                # Jinja2 HTML, one per page + base.html layout
├── static/{css,js}            # original stylesheet + vendored Chart.js (no CDN)
├── data/                      # SQLite DB + Lab 01 isolated session files (gitignored)
├── results/                    # CSV/JSON exports land here (gitignored)
├── evidence/                    # suggested folder for your own screenshots
├── tests/                        # pytest suite (see below)
├── LAB_GUIDE.md
├── EVIDENCE_CHECKLIST.md
├── REPORT_OUTLINE.md
├── AI_USAGE.md
└── CHANGELOG.md
```

## 5. Running the tests

```bash
python3 -m pytest tests/ -v
```

48 tests, all passing in this build (see `AI_USAGE.md` for exactly what was
and wasn't verified). Two notes:

- `tests/test_john_runner.py` auto-**skips** (not fails) if `john` or the
  wordlist isn't installed on the machine running the tests — it never fakes
  a pass.
- Tests use an isolated temporary SQLite file (see `tests/conftest.py`), never
  your real `data/experiments.sqlite3`.

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| Lab 01 page shows `john: not found` | Install it: `sudo apt-get install john` (Linux/WSL). On plain Windows this Lab cannot run John directly — use WSL. |
| Lab 01 shows `wordlist: missing` | The package should install `/usr/share/john/password.lst` automatically; if not, `sudo apt-get install john-data` or point `JOHN_PATH`/install the wordlist manually. |
| `ModuleNotFoundError: Crypto` | You installed `pycrypto` instead of `pycryptodome` at some point — run `pip uninstall pycrypto && pip install pycryptodome`. |
| Port already in use | Set `FLASK_PORT=5050` (or any free port) in `.env`. |
| Lab 06 "secure" notes stop decrypting after a restart | Expected if `DATA_ENCRYPTION_KEY` isn't set in `.env` (a new random key is generated each run) — set a fixed key as shown above. |
| Uploading an image to Lab 03 fails | Max upload size is 8 MB; use a smaller image or the built-in sample. |

## 7. Scope note (read before writing the report)

The lecturer's `pass.pdf` lab ("OS Security Lab: Using John the Ripper") also
contains a separate **"Lab Assignment: Hydra Password Cracking Tool"**
section. **That assignment is out of scope for this build** — it targets live
network services (SSH/FTP/web login forms), which is a different exercise
from the offline hash-cracking this project automates. Confirm with your
lecturer whether/how the Hydra assignment should be completed separately.
See `AI_USAGE.md` for the full disclosure of what is AI-assisted vs. what your
group must personally run and verify.
