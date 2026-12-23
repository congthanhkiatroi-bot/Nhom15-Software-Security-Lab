"""
lab06_secure_storage.py
------------------------
Lab 06 - Secure Data Storage Application.

Dang ky CUNG MOT tai khoan gia lap (username/password/ghi chu bi mat) vao
HAI phien ban song song de so sanh truc tiep:

  * "insecure" (THIET KE XAU - CHI de minh hoa, khong duoc dung thuc te):
      - mat khau: SHA-256 THUAN, khong salt
      - ghi chu: AES-ECB voi 1 khoa CO DINH, HARDCODE ngay trong file nay
        (co chu dich, de lam vi du phan dien - khoa nay KHONG phai la
        DATA_ENCRYPTION_KEY that cua ung dung)
      - khong co xac thuc toan ven du lieu

  * "secure" (THIET KE DUNG):
      - mat khau: Argon2id (salt ngau nhien, cham, ton bo nho)
      - ghi chu: AES-GCM voi config.DATA_ENCRYPTION_KEY (doc tu .env, KHONG
        hardcode), nonce ngau nhien MOI LAN ghi, co Authentication Tag

Nut "Tamper" sua truc tiep 1 bit trong ban ma da LUU TRONG CSDL (mo phong
du lieu bi hong/bi sua), roi thu dang nhap lai de xem phien ban nao phat
hien duoc su thay doi.
"""
from flask import Blueprint, render_template, request, flash

from modules import crypto_utils as cu, hashing_utils as hu, db
import config

bp = Blueprint("lab06", __name__, template_folder="../templates")

LAB = "lab06"
TITLE = "Secure Data Storage Application"

# Khoa "xau" dung RIENG cho vi du minh hoa thiet ke KHONG an toan o tren.
# Day la mot phan CUA BAI HOC (ECB + khoa co dinh hardcode la sai), KHONG
# phai la co che bao mat that cua ung dung - KHONG tai su dung khoa nay cho
# bat ky noi nao khac.
_INSECURE_DEMO_KEY = bytes.fromhex("00" * 16)


def _register_insecure(username, password, note):
    pwd_hash = hu.sha256_plain(password)
    ct = cu.aes_ecb_encrypt(_INSECURE_DEMO_KEY, note.encode("utf-8"), pad=True)
    db.upsert_account("insecure", username, pwd_hash, note_nonce="", note_ciphertext=ct.hex(), note_tag=None)


def _register_secure(username, password, note):
    pwd_hash, _ = hu.make_argon2_hash(password)
    nonce = cu.random_bytes(12)
    ct, tag = cu.aes_gcm_encrypt(config.DATA_ENCRYPTION_KEY, nonce, note.encode("utf-8"))
    db.upsert_account("secure", username, pwd_hash, note_nonce=nonce.hex(), note_ciphertext=ct.hex(), note_tag=tag.hex())


def _login_insecure(username, password):
    acc = db.get_account("insecure", username)
    if not acc:
        return {"ok": False, "error": "Khong tim thay tai khoan (insecure)."}
    if hu.sha256_plain(password) != acc["password_hash"]:
        return {"ok": False, "error": "Sai mat khau."}
    try:
        note = cu.aes_ecb_decrypt(_INSECURE_DEMO_KEY, cu.from_hex(acc["note_ciphertext"]), unpad=True)
        return {"ok": True, "note": note.decode("utf-8", errors="replace"), "warning": None}
    except cu.LabCryptoError as e:
        # ECB/PKCS7 doi khi van bao loi padding khi du lieu bi sua - nhung day
        # CHI LA TINH CO (loi dinh dang), khong phai co che kiem tra toan ven.
        return {"ok": False, "error": f"Giai ma loi (tinh co phat hien qua padding, KHONG phai xac thuc that su): {e}"}


def _login_secure(username, password):
    acc = db.get_account("secure", username)
    if not acc:
        return {"ok": False, "error": "Khong tim thay tai khoan (secure)."}
    if not hu.verify_argon2_hash(password, acc["password_hash"]):
        return {"ok": False, "error": "Sai mat khau."}
    try:
        note = cu.aes_gcm_decrypt(
            config.DATA_ENCRYPTION_KEY, cu.from_hex(acc["note_nonce"]),
            cu.from_hex(acc["note_ciphertext"]), cu.from_hex(acc["note_tag"]),
        )
        return {"ok": True, "note": note.decode("utf-8", errors="replace"), "warning": None}
    except cu.LabCryptoError as e:
        return {"ok": False, "error": str(e)}


@bp.route("/", methods=["GET", "POST"])
def index():
    username = request.form.get("username", "alice")
    password = request.form.get("password", "Summer2026!")
    note = request.form.get("note", "My bank PIN is 4821")
    action = request.form.get("action", "")
    login_insecure_result = None
    login_secure_result = None

    try:
        if action == "register":
            _register_insecure(username, password, note)
            _register_secure(username, password, note)
            flash(f"Da dang ky '{username}' o CA HAI phien ban.", "ok")
            db.save_experiment(LAB, TITLE, {"action": "register", "username": username}, {"ok": True})

        elif action == "login":
            login_insecure_result = _login_insecure(username, password)
            login_secure_result = _login_secure(username, password)
            db.save_experiment(LAB, TITLE, {"action": "login", "username": username},
                                {"insecure_ok": login_insecure_result["ok"], "secure_ok": login_secure_result["ok"]})

        elif action == "tamper":
            new_i = db.tamper_account_ciphertext("insecure", username, byte_idx=0, bit_idx=0)
            new_s = db.tamper_account_ciphertext("secure", username, byte_idx=0, bit_idx=0)
            if new_i is None or new_s is None:
                flash("Chua co tai khoan nay o ca hai phien ban - hay Register truoc.", "error")
            else:
                flash("Da dao bit dau tien cua ban ma da LUU TRONG CSDL, o ca hai phien ban.", "ok")
            db.save_experiment(LAB, TITLE, {"action": "tamper", "username": username}, {"tampered": True})

        elif action == "reset":
            db.delete_accounts()
            flash("Da xoa toan bo tai khoan gia lap cua Lab 06.", "ok")
    except Exception as e:
        flash(f"Loi: {e}", "error")

    accounts = db.list_accounts()
    return render_template(
        "lab06.html", active="lab06", username=username, password=password, note=note,
        login_insecure_result=login_insecure_result, login_secure_result=login_secure_result,
        accounts=accounts, dek_is_ephemeral=config.DATA_ENCRYPTION_KEY_IS_EPHEMERAL,
        dek_error=config.DATA_ENCRYPTION_KEY_ERROR,
    )
