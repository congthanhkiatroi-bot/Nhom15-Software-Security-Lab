"""
lab01_password_security.py
---------------------------
Lab 01 - Weak Password Security.

Dua tren bai Lab goc cua giang vien "OS Security Lab: Using John the Ripper
to Crack Linux Passwords" (pass.pdf): cau truc /etc/passwd va /etc/shadow,
y nghia cua salt, va cach dung John the Ripper o che do tu dien.

PHAN KE THUA tu Lab goc: khai niem passwd/shadow, dinh dang hash $6$...,
cach doc output cua John, y nghia cua salt.

PHAN NHOM TU MO RONG: thay vi thao tac truc tiep /etc/passwd, /etc/shadow
that cua he dieu hanh (yeu cau quyen root toan he thong va KHONG an toan
cho may chay thu nghiem), nhom tao MOT FILE HASH RIENG, cach ly, voi
nguoi dung/mat khau gia lap do chinh nguoi xem nhap tren giao dien web -
roi chay that su John the Ripper tren file do. Ket qua la that 100%,
chi la khong dung toi tai khoan that cua he dieu hanh.
"""
from flask import Blueprint, render_template, request, flash

from modules import db, john_runner

bp = Blueprint("lab01", __name__, template_folder="../templates")

LAB = "lab01"
TITLE = "Weak Password Security"

DEFAULT_GROUPS = [
    ("very_weak", "123456"),
    ("dictionary_word", "password"),
    ("medium_mixedcase", "Password123"),
    ("strong_random", "xQ7mK9vL2pR4zT"),
]


@bp.route("/", methods=["GET", "POST"])
def index():
    result = None
    groups_in = DEFAULT_GROUPS
    if request.method == "POST":
        groups_in = []
        for key, default_pwd in DEFAULT_GROUPS:
            pwd = request.form.get(key, "").strip() or default_pwd
            groups_in.append((key, pwd))
        groups_dict = dict(groups_in)

        result = john_runner.run_experiment(groups_dict)

        if result["available"]:
            db.save_experiment(
                lab=LAB,
                title=TITLE,
                inputs={"groups": groups_dict},
                outputs={
                    "status": result["status"],
                    "returncode": result["returncode"],
                    "cracked": result["cracked"],
                    "not_cracked": result["not_cracked"],
                    "elapsed_seconds": result["elapsed_seconds"],
                },
            )
            if result["status"] == "tool_error":
                flash(result["reason"], "error")
            elif result["status"] == "timeout" and result["reason"]:
                flash(result["reason"], "warn")
        else:
            flash(result["reason"], "error")

    john_ok = john_runner.find_john_binary() is not None
    wordlist_ok = john_runner.wordlist_available()
    return render_template(
        "lab01.html",
        active="lab01",
        groups=groups_in,
        result=result,
        john_ok=john_ok,
        wordlist_ok=wordlist_ok,
    )
