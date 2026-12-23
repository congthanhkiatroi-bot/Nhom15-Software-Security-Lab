# Nhom15 Software Security Lab

**Group 15 — Information Security — HCMUTE**
Nguyễn Công Thành (leader) · Ngô Quang Trường · Lê Quang Thắng

A local Flask web app with **6 hands-on labs** across 3 modules:

| Module | Owner | Labs |
|---|---|---|
| 1 — Password Security | Ngô Quang Trường | Lab 01 (Weak Password Security), Lab 02 (Hashing, Salt & Argon2id) |
| 2 — Block Cipher Modes | Nguyễn Công Thành | Lab 03 (Image Encryption — ECB/CBC/CFB-128/OFB/CTR + Compare All Modes), Lab 04 (Keystream Reuse — CTR & OFB) |
| 3 — Secure Implementation | Lê Quang Thắng | Lab 05 (Ciphertext Tampering & Error Propagation — all 6 modes incl. GCM), Lab 06 (Secure Data Storage) |

This project covers all **5 Block Cipher Modes of Operation** (ECB, CBC, CFB-128, OFB, CTR), along with **AES-GCM** as an authenticated-encryption extension. See `CHANGELOG.md` for release history and upgrade steps.

All metrics displayed in the web interface (crack times, hashing times, Hamming distances, repeated-block counts, SHA-256 digests, and authentication tags) are **computed live** at runtime. The server binds only to `127.0.0.1`, does not access real OS user accounts, and operates strictly on simulated accounts and sample data.

> ⚠️ **For local educational use only.** Run this on a local machine or VM. Lab 01 invokes the real `john` (John the Ripper) binary only on temporary hash files created under `data/lab01_sessions/` and never reads `/etc/shadow` or any system file.

---

## 1. Requirements

- Python 3.9–3.14 (tested on Ubuntu/WSL2 with Python 3.14 and on Python 3.13)
- Ubuntu/Debian, or Windows + WSL (Ubuntu). Plain Windows works for everything **except Lab 01**, which needs the `john` package (Linux/WSL only).
- `pip` and `venv` (recommended)

> **Python 3.14 note:** `requirements.txt` uses `Pillow>=12.0,<13.0` and `pytest>=9.0,<10.0` because `Pillow 10.4.0` fails to compile on Python 3.14. Both ranges have been tested on Ubuntu/WSL2 (Python 3.14) and Python 3.13. If you are updating an existing virtual environment, re-run `pip install -r requirements.txt` (see `CHANGELOG.md` for upgrade steps).

## 2. Setup

```bash
# 1) Clone / unzip this project, then from its root folder:
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate

# 2) Install Python dependencies
pip install -r requirements.txt

# 3) (Ubuntu / WSL only) Install John the Ripper for Lab 01
sudo apt-get update
sudo apt-get install -y john

# 4) Copy the example environment file and (optionally) edit it
cp .env.example .env
```

On Python 3.13+, the standard-library `crypt` module has been removed (PEP 594). This project uses `passlib` instead, so no extra configuration is required on Python 3.9–3.14.

### `.env` — what it configures

| Variable | Purpose | Required? |
|---|---|---|
| `FLASK_SECRET_KEY` | Signs Flask's session cookie (not used by any cryptographic lab). | No — falls back to a default key for local use |
| `FLASK_DEBUG` | `1` to enable Flask's debugger and auto-reload during development | No (default: `0`) |
| `FLASK_PORT` | Port the dev server listens on | No (default: `5000`) |
| `JOHN_PATH` | Explicit path to the `john` binary if auto-discovery fails | No |
| `DATA_ENCRYPTION_KEY` | 64 hex chars (32 bytes) — AES-256 key used **only** by Lab 06's secure storage path | No (recommended — see below) |

If `DATA_ENCRYPTION_KEY` is left empty, the app generates a random key **in memory** on each startup and shows a yellow warning banner on the Lab 06 page. Previously stored "secure" notes will fail to decrypt after a restart, which is expected behavior. To configure a persistent key:

```bash
python3 -c "import os; print(os.urandom(32).hex())"
# paste the 64-hex-character output into .env as DATA_ENCRYPTION_KEY=...
```

## 3. Running the app

```bash
python3 app.py
```

Then open **http://127.0.0.1:5000** (or whichever `FLASK_PORT` you set) in a browser. The sidebar lists the Dashboard, all 6 Labs grouped by module, and an Experiment History page.

## 4. Project layout

```text
Nhom15_SoftwareSecurityLab/
├── app.py                     # Flask app factory, Dashboard + History routes
├── config.py                  # .env-driven configuration
├── requirements.txt
├── .env.example
├── modules/                   # One file per Lab + shared helpers
│   ├── db.py                  # SQLite: experiment history + lab06 accounts
│   ├── crypto_utils.py        # AES ECB/CBC/CFB-128/OFB/CTR/GCM, PKCS7, mode registry (PyCryptodome)
│   ├── hashing_utils.py       # SHA-512-crypt (passlib), SHA-256, Argon2id
│   ├── john_runner.py         # John the Ripper subprocess integration
│   ├── image_utils.py         # Pillow helpers for Lab 03
│   ├── lab01_password_security.py
│   ├── lab02_password_hashing.py
│   ├── lab03_image_encryption.py
│   ├── lab04_ctr_nonce.py
│   ├── lab05_integrity.py
│   └── lab06_secure_storage.py
├── templates/                 # Jinja2 HTML, one per page + base.html layout
├── static/{css,js}            # Stylesheet + local Chart.js (no CDN)
├── data/                      # SQLite DB + Lab 01 isolated session files (gitignored)
├── results/                   # CSV/JSON exports (gitignored)
├── evidence/                  # Experiment screenshots
├── tests/                     # pytest suite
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

All 48 tests pass on Ubuntu/WSL2. Notes:

- `tests/test_john_runner.py` automatically **skips** if `john` or the wordlist is not installed on the system.
- Tests run against an isolated temporary SQLite database (see `tests/conftest.py`) and do not modify `data/experiments.sqlite3`.

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| Lab 01 page shows `john: not found` | Install John the Ripper with `sudo apt-get install john` (Linux/WSL). On Windows without WSL, Lab 01 cannot run John directly. |
| Lab 01 shows `wordlist: missing` | Normally included at `/usr/share/john/password.lst`. If missing, run `sudo apt-get install john-data` or install/configure a wordlist manually. |
| `ModuleNotFoundError: Crypto` | If `pycrypto` was installed instead of `pycryptodome`, run `pip uninstall pycrypto && pip install pycryptodome`. |
| Port already in use | Set `FLASK_PORT=5050` (or another free port) in `.env`. |
| Lab 06 "secure" notes stop decrypting after a restart | Expected when `DATA_ENCRYPTION_KEY` is not set in `.env` (a new random key is generated each run). Set a fixed key as shown in Section 2. |
| Uploading an image to Lab 03 fails | Maximum upload size is 8 MB; use a smaller image or the built-in sample. |

## 7. Scope note

This project focuses on **offline password hash cracking** (via John the Ripper) and **block cipher mode experiments**. Network-service cracking tools such as Hydra (targeting live SSH, FTP, or web login forms) are outside the scope of this repository.