"""
app.py
------
Diem khoi dong cua ung dung Flask. Chay bang:

    python app.py

File nay CHI lam nhiem vu: tao app, doc config, khoi tao database, dang ky
cac "blueprint" (moi Lab la 1 blueprint rieng trong modules/labXX_*.py), va
dinh nghia trang Dashboard + trang Experiment History dung chung.

Logic nghiep vu (ma hoa, bam mat khau, John the Ripper, ...) KHONG nam o day -
no nam trong tung file modules/labXX_*.py va modules/*_utils.py de de doc,
de bao ve tung phan rieng le.
"""
from flask import Flask, render_template, request, Response, redirect, url_for, flash

import config
from modules import db


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = config.SECRET_KEY
    app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024  # 8MB - du cho anh BMP thi nghiem

    db.init_db()

    # Dang ky blueprint cua tung Lab (import noi bo de tranh import vong)
    from modules.lab01_password_security import bp as lab01_bp
    from modules.lab02_password_hashing import bp as lab02_bp
    from modules.lab03_image_encryption import bp as lab03_bp
    from modules.lab04_ctr_nonce import bp as lab04_bp
    from modules.lab05_integrity import bp as lab05_bp
    from modules.lab06_secure_storage import bp as lab06_bp

    app.register_blueprint(lab01_bp, url_prefix="/lab01")
    app.register_blueprint(lab02_bp, url_prefix="/lab02")
    app.register_blueprint(lab03_bp, url_prefix="/lab03")
    app.register_blueprint(lab04_bp, url_prefix="/lab04")
    app.register_blueprint(lab05_bp, url_prefix="/lab05")
    app.register_blueprint(lab06_bp, url_prefix="/lab06")

    @app.route("/")
    def home():
        labs = [
            ("01", "Weak Password Security", "Module 1 · Trường", "Cracking weak passwords with real John the Ripper, in an isolated test file.", "lab01.index"),
            ("02", "Hashing, Salt & Argon2id", "Module 1 · Trường", "Why salt matters, and why Argon2id beats plain SHA-256 for password storage.", "lab02.index"),
            ("03", "Image Encryption", "Module 2 · Thành", "Real AES-ECB/CBC/CTR on a BMP image's pixel body — pattern leakage, visualised.", "lab03.index"),
            ("04", "CTR Nonce Reuse", "Module 2 · Thành", "Two messages, one reused nonce: recovering P1 XOR P2 from the ciphertexts alone.", "lab04.index"),
            ("05", "Tampering & Integrity", "Module 3 · Thắng", "Flip a bit in the ciphertext: CBC/CTR stay silent, AES-GCM refuses to decrypt.", "lab05.index"),
            ("06", "Secure Data Storage", "Module 3 · Thắng", "Insecure vs secure account storage, side by side, under the same tamper test.", "lab06.index"),
        ]
        recent = db.list_experiments(limit=8)
        return render_template("index.html", active="home", labs=labs, recent=recent)

    @app.route("/history")
    def history():
        lab_filter = request.args.get("lab") or None
        rows = db.list_experiments(lab=lab_filter, limit=300)
        return render_template("history.html", active="history", rows=rows, lab_filter=lab_filter)

    @app.route("/history/export.<fmt>")
    def history_export(fmt):
        lab_filter = request.args.get("lab") or None
        if fmt == "csv":
            body = db.export_csv(lab=lab_filter)
            return Response(body, mimetype="text/csv",
                             headers={"Content-Disposition": "attachment; filename=experiment_history.csv"})
        elif fmt == "json":
            body = db.export_json(lab=lab_filter)
            return Response(body, mimetype="application/json",
                             headers={"Content-Disposition": "attachment; filename=experiment_history.json"})
        flash("Dinh dang xuat khong hop le (chi ho tro csv hoac json).", "error")
        return redirect(url_for("history"))

    @app.route("/history/clear", methods=["POST"])
    def history_clear():
        lab_filter = request.form.get("lab") or None
        db.clear_experiments(lab=lab_filter)
        flash("Da xoa lich su thuc nghiem.", "ok")
        return redirect(url_for("history", lab=lab_filter) if lab_filter else url_for("history"))

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=config.PORT, debug=config.DEBUG)
