"""
db.py
-----
Luu lich su thuc nghiem (Experiment History) vao SQLite, va xuat ra CSV/JSON
de phuc vu viet bao cao. Dung thu vien sqlite3 co san cua Python, khong can
cai them package nao - giu don gian, de giai thich khi bao ve do an.

Moi dong trong bang "experiments" la MOT lan bam nut "Run Demo" o bat ky Lab nao.
"""
import csv
import json
import sqlite3
from datetime import datetime, timezone

import config


def get_connection():
    """Mo ket noi toi file SQLite. Moi request Flask tu mo/dong rieng cho don gian."""
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Tao cac bang neu chua co. Goi 1 lan khi app khoi dong."""
    conn = get_connection()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS experiments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            lab TEXT NOT NULL,
            title TEXT NOT NULL,
            inputs TEXT NOT NULL,
            outputs TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    # Bang tai khoan gia lap cho Lab 06 (khong lien quan den tai khoan he dieu hanh that).
    # version = 'insecure' | 'secure'; moi (username, version) la 1 ban ghi rieng, de co
    # the dang ky cung 1 username o ca hai phien ban va so sanh truc tiep.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS lab06_accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            version TEXT NOT NULL,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            note_nonce TEXT NOT NULL,
            note_ciphertext TEXT NOT NULL,
            note_tag TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(version, username)
        )
        """
    )
    conn.commit()
    conn.close()


def save_experiment(lab, title, inputs: dict, outputs: dict):
    """
    Luu mot lan thuc nghiem thuc te vao SQLite.
    inputs/outputs la dict - duoc luu duoi dang chuoi JSON trong 1 cot TEXT,
    don gian hon la tao them bang rieng cho tung Lab.
    """
    conn = get_connection()
    conn.execute(
        "INSERT INTO experiments (lab, title, inputs, outputs, created_at) VALUES (?,?,?,?,?)",
        (
            lab,
            title,
            json.dumps(inputs, ensure_ascii=False),
            json.dumps(outputs, ensure_ascii=False),
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        ),
    )
    conn.commit()
    conn.close()


def list_experiments(lab=None, limit=200):
    """Lay danh sach cac lan thuc nghiem, moi nhat truoc. Loc theo Lab neu co."""
    conn = get_connection()
    if lab:
        rows = conn.execute(
            "SELECT * FROM experiments WHERE lab=? ORDER BY id DESC LIMIT ?",
            (lab, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM experiments ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def clear_experiments(lab=None):
    """Dung cho nut Reset - xoa lich su (toan bo hoac cua rieng 1 Lab)."""
    conn = get_connection()
    if lab:
        conn.execute("DELETE FROM experiments WHERE lab=?", (lab,))
    else:
        conn.execute("DELETE FROM experiments")
    conn.commit()
    conn.close()


def export_csv(lab=None):
    """Tra ve noi dung CSV (dang chuoi) cua lich su thuc nghiem."""
    rows = list_experiments(lab=lab, limit=10000)
    import io

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "lab", "title", "inputs", "outputs", "created_at"])
    for r in rows:
        writer.writerow([r["id"], r["lab"], r["title"], r["inputs"], r["outputs"], r["created_at"]])
    return buf.getvalue()


# ---------------------------------------------------- Lab 06 accounts -----
def upsert_account(version, username, password_hash, note_nonce, note_ciphertext, note_tag):
    """Tao moi hoac ghi de 1 tai khoan gia lap (insecure/secure) cho Lab 06."""
    conn = get_connection()
    conn.execute(
        """
        INSERT INTO lab06_accounts (version, username, password_hash, note_nonce, note_ciphertext, note_tag, created_at)
        VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(version, username) DO UPDATE SET
            password_hash=excluded.password_hash, note_nonce=excluded.note_nonce,
            note_ciphertext=excluded.note_ciphertext, note_tag=excluded.note_tag,
            created_at=excluded.created_at
        """,
        (version, username, password_hash, note_nonce, note_ciphertext, note_tag,
         datetime.now(timezone.utc).isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()


def get_account(version, username):
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM lab06_accounts WHERE version=? AND username=?", (version, username)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def list_accounts():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM lab06_accounts ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def tamper_account_ciphertext(version, username, byte_idx, bit_idx):
    """Dao 1 bit trong note_ciphertext da luu - mo phong du lieu bi sua/hong trong CSDL that."""
    acc = get_account(version, username)
    if not acc:
        return None
    data = bytearray.fromhex(acc["note_ciphertext"])
    byte_idx = max(0, min(byte_idx, len(data) - 1))
    data[byte_idx] ^= (1 << bit_idx)
    conn = get_connection()
    conn.execute(
        "UPDATE lab06_accounts SET note_ciphertext=? WHERE version=? AND username=?",
        (data.hex(), version, username),
    )
    conn.commit()
    conn.close()
    return data.hex()


def delete_accounts():
    conn = get_connection()
    conn.execute("DELETE FROM lab06_accounts")
    conn.commit()
    conn.close()


def export_json(lab=None):
    """Tra ve noi dung JSON (dang chuoi) cua lich su thuc nghiem."""
    rows = list_experiments(lab=lab, limit=10000)
    # Giai ma lai inputs/outputs tu chuoi JSON thanh object cho de doc trong file xuat ra
    for r in rows:
        r["inputs"] = json.loads(r["inputs"])
        r["outputs"] = json.loads(r["outputs"])
    return json.dumps(rows, ensure_ascii=False, indent=2)
