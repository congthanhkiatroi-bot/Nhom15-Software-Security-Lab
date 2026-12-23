"""
lab03_image_encryption.py
--------------------------
Lab 03 - Image Encryption and Pattern Leakage.

Ma hoa THAT (PyCryptodome) phan du lieu pixel cua mot anh bang ca 5 mode
Block Cipher Modes of Operation da thuyet trinh (ECB, CBC, CFB-128, OFB,
CTR), roi so sanh truc quan + bang so lieu that (so khoi 16-byte lap lai,
SHA-256 doi chieu sau khi giai ma, thoi gian ma hoa, kich thuoc padding).

Day la phien ban KE THUA kien thuc tu bai thuyet trinh Block Cipher Modes
cua nhom (da lam truoc do), ung dung vao Lab Software Security moi, voi
backend la Python/Flask/PyCryptodome thay vi file HTML doc lap.

Co 2 che do chay:
- So sanh 2 mode (nhu ban cu) - chon Mode A / Mode B.
- "Compare All Modes" - chay CA 5 mode cung luc tren CUNG mot anh/khoa/IV
  de co mot bang + bieu do day du, tien cho viet bao cao.
"""
import time

from flask import Blueprint, render_template, request, flash

from modules import crypto_utils as cu
from modules import image_utils as iu
from modules import db

bp = Blueprint("lab03", __name__, template_folder="../templates")

LAB = "lab03"
TITLE = "Image Encryption & Pattern Leakage"

MODES = ["ecb", "cbc", "cfb", "ofb", "ctr"]


def _run_mode(mode, key, iv, body, width, height):
    """
    Chay ma hoa + giai ma THAT cho 1 mode tren CUNG 1 du lieu pixel.

    QUAN TRONG (dung chuan tung mode): PKCS#7 padding CHI duoc ap dung cho
    ECB/CBC (vi AES la block cipher, du lieu phai la boi so cua 16 byte).
    CFB/OFB/CTR la cac mode "stream-like" - KHONG duoc dem padding mot cach
    khong can thiet, vi chung ma hoa dung bang do dai du lieu dau vao.
    """
    needs_pad = mode in ("ecb", "cbc")

    start = time.perf_counter()
    if mode == "ecb":
        ct = cu.aes_ecb_encrypt(key, body, pad=True)
    elif mode == "cbc":
        ct = cu.aes_cbc_encrypt(key, iv, body, pad=True)
    elif mode == "cfb":
        ct = cu.aes_cfb_encrypt(key, iv, body, segment_size=128)
    elif mode == "ofb":
        ct = cu.aes_ofb_encrypt(key, iv, body)
    else:  # ctr
        ct = cu.aes_ctr_encrypt(key, iv, body)
    enc_time = time.perf_counter() - start

    start = time.perf_counter()
    if mode == "ecb":
        back = cu.aes_ecb_decrypt(key, ct, unpad=True)
    elif mode == "cbc":
        back = cu.aes_cbc_decrypt(key, iv, ct, unpad=True)
    elif mode == "cfb":
        back = cu.aes_cfb_decrypt(key, iv, ct, segment_size=128)
    elif mode == "ofb":
        back = cu.aes_ofb_decrypt(key, iv, ct)
    else:
        back = cu.aes_ctr_decrypt(key, iv, ct)
    dec_time = time.perf_counter() - start

    before = cu.count_repeated_blocks(body)
    after = cu.count_repeated_blocks(ct)
    sha_original = cu.sha256_hex(body)
    sha_decrypted = cu.sha256_hex(back)

    # Anh truc quan hoa dung dung do dai ban goc (bo phan padding them vao cuoi,
    # neu co) de kich thuoc anh hien thi khop voi anh goc.
    view_ct = ct[: len(body)]

    return {
        "mode": mode,
        "mode_label": cu.MODE_REGISTRY[mode]["label"],
        "padded": needs_pad,
        "ciphertext_size": len(ct),
        "plaintext_size": len(body),
        "padding_added": len(ct) - len(body) if needs_pad else 0,
        "repeated_before": before["repeated_blocks"],
        "repeated_after": after["repeated_blocks"],
        "total_blocks_before": before["total_blocks"],
        "distinct_blocks_after": after["distinct_blocks"],
        "sha256_original": sha_original,
        "sha256_decrypted": sha_decrypted,
        "roundtrip_ok": sha_original == sha_decrypted,
        "encrypt_time_ms": round(enc_time * 1000, 3),
        "decrypt_time_ms": round(dec_time * 1000, 3),
        "cipher_png_b64": iu.rgb_bytes_to_png_b64(view_ct, width, height),
        "decrypted_png_b64": iu.rgb_bytes_to_png_b64(back, width, height),
    }


def _load_source_image():
    """
    Doc anh tu form (upload hoac anh mau co san). Tra ve (img, source_label).
    Dung chung cho ca che do so sanh-2-mode va Compare All Modes.
    """
    upload = request.files.get("image_file")
    if upload and upload.filename:
        orig_bytes = upload.read()
        img = iu.load_image_any(orig_bytes)
        source_label = f"uploaded file: {upload.filename}"
    else:
        img = iu.make_sample_image()
        source_label = "built-in sample image (original.bmp was not supplied to this build)"
    return img, source_label


@bp.route("/", methods=["GET", "POST"])
def index():
    result = None
    all_result = None
    mode_a = request.form.get("mode_a", "ecb")
    mode_b = request.form.get("mode_b", "cbc")
    key_hex = request.form.get("key_hex", "").strip()
    iv_hex = request.form.get("iv_hex", "").strip()
    key_size = int(request.form.get("key_size", "16"))
    run_mode = request.form.get("run_mode", "pair")  # "pair" | "all"

    original_png_b64 = None
    source_label = None

    if request.method == "POST":
        try:
            img, source_label = _load_source_image()
            body, width, height = iu.image_to_rgb_bytes(img)
            original_png_b64 = iu.image_to_png_b64(img)

            key = cu.from_hex(key_hex) if key_hex else cu.random_bytes(key_size)
            iv = cu.from_hex(iv_hex) if iv_hex else cu.random_bytes(16)
            cu.validate_key(key)

            if run_mode == "all":
                # Compare All Modes: chay CA 5 mode cung mot anh/khoa/IV, de
                # bang so lieu + bieu do so sanh cong bang voi nhau (chi khac
                # nhau o CHINH MODE, khong khac vi key/anh khac nhau).
                all_runs = [_run_mode(m, key, iv, body, width, height) for m in MODES]
                all_result = {
                    "source_label": source_label,
                    "width": width, "height": height,
                    "pixel_body_size": len(body),
                    "key_hex": key.hex(), "iv_hex": iv.hex(),
                    "repeated_original": cu.count_repeated_blocks(body),
                    "runs": all_runs,
                }
                db.save_experiment(
                    lab=LAB, title=TITLE,
                    inputs={"run_mode": "all", "key_size": key_size, "source": source_label},
                    outputs={
                        r["mode"]: {k: v for k, v in r.items() if "png" not in k}
                        for r in all_runs
                    },
                )
            else:
                res_a = _run_mode(mode_a, key, iv, body, width, height)
                res_b = _run_mode(mode_b, key, iv, body, width, height)

                result = {
                    "source_label": source_label,
                    "width": width, "height": height,
                    "pixel_body_size": len(body),
                    "key_hex": key.hex(), "iv_hex": iv.hex(),
                    "repeated_original": cu.count_repeated_blocks(body),
                    "a": res_a, "b": res_b,
                }

                db.save_experiment(
                    lab=LAB, title=TITLE,
                    inputs={"mode_a": mode_a, "mode_b": mode_b, "key_size": key_size, "source": source_label},
                    outputs={
                        "a": {k: v for k, v in res_a.items() if "png" not in k},
                        "b": {k: v for k, v in res_b.items() if "png" not in k},
                    },
                )
        except cu.LabCryptoError as e:
            flash(f"{e.kind}: {e}", "error")
        except iu.UnsupportedImageError as e:
            flash(str(e), "error")
        except Exception as e:  # loi bat ngo khac
            flash(f"Khong xu ly duoc anh: {e}", "error")

    return render_template(
        "lab03.html", active="lab03",
        mode_a=mode_a, mode_b=mode_b, key_hex=key_hex, iv_hex=iv_hex, key_size=key_size,
        modes=MODES, mode_registry=cu.MODE_REGISTRY, result=result, all_result=all_result,
        original_png_b64=original_png_b64,
    )
