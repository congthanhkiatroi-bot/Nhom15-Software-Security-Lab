"""
lab05_integrity.py
-------------------
Lab 05 - Ciphertext Tampering, Error Propagation & Integrity.

Ma hoa CUNG mot thong diep (nhieu khoi AES) bang CA 6 MODE da hoc (ECB, CBC,
CFB-128, OFB, CTR, GCM), cho phep nguoi dung sua truc tiep (hoac dung nut
"flip 1 bit") tren ban ma hien thi, roi giai ma THAT bang ca 6 de so sanh:

- ECB        : 1 bit sai -> CHI khoi do bi sai hoan toan, khong lan sang khoi khac.
- CBC        : 1 bit sai -> khoi hien tai sai hoan toan + khoi KE TIEP lech
               dung 1 bit (do XOR voi ciphertext truoc).
- CFB-128    : tuong tu CBC nhung co che sai khac (feedback la ciphertext,
               ap dung SAU E_K).
- OFB        : 1 bit sai -> CHI dung 1 bit tuong ung bi sai, khong lan truyen
               (keystream doc lap voi ciphertext).
- CTR        : giong OFB - 1 bit sai -> CHI 1 bit tuong ung bi sai.
- GCM        : tinh lai Authentication Tag that su; neu sai, KHONG tra ve
               plaintext nao ca (tu choi hoan toan), bat ke lan truyen loi
               ve mat du lieu la gi.

Lab nay con phan biet RO 2 loai "loi 1 bit" khac nhau ve ban chat:
1. Loi 1 bit tren CIPHERTEXT truoc khi giai ma (hanh dong "flip bit" ben
   duoi) - day la mot LOI TRUYEN TAI/TAN CONG thuc su, va cach no lan truyen
   phu thuoc hoan toan vao MODE (xem bang tren).
2. Loi 1 bit tren PLAINTEXT GOC truoc khi ma hoa (hanh dong rieng
   "encrypt_flipped_plaintext" ben duoi) - day KHONG phai loi truyen tai, ma
   don gian la MOT BAN RO KHAC. Ciphertext tu nhien se khac, nhung giai ma
   lai HOAN TOAN CHINH XAC o ca 6 mode (khong co bit "sai" nao ca, vi ban
   ma luon tu-nhat-quan voi du lieu goc cua no) - khong co khai niem "lan
   truyen loi" o day, vi khong co loi nao xay ra sau khi ma hoa.
"""
import html

from flask import Blueprint, render_template, request, flash

from modules import crypto_utils as cu, db

bp = Blueprint("lab05", __name__, template_folder="../templates")

LAB = "lab05"
TITLE = "Ciphertext Tampering, Error Propagation & Integrity"

ALL_MODES = ["ecb", "cbc", "cfb", "ofb", "ctr", "gcm"]

# Thong diep gia lap DU DAI, nhieu khoi AES (>=5 khoi 16-byte) de the hien ro
# su lan truyen loi giua cac khoi - 1 khoi/khong du dai se khong the hien
# duoc su khac biet giua ECB/CBC/CFB (chi anh huong 1-2 khoi) va mot thong
# diep ngan hon chi co 1 khoi.
DEFAULT_MESSAGE = "TRANSFER $100000 FROM ACCOUNT 1234567890 TO ACCOUNT 9876543210 - REF INV-2026-015-CONFIDENTIAL-TEST"


def _flip_bit_hex(hex_str: str, byte_idx: int, bit_idx: int) -> str:
    return cu.flip_bit(cu.from_hex(hex_str), byte_idx, bit_idx).hex()


def _byte_diff_html(ref_bytes: bytes, got_bytes: bytes) -> str:
    """
    So sanh THEO TUNG BYTE (khong theo tung ky tu da decode) va boc <mark> quanh
    byte khac voi ban goc, hien thi moi byte nhu 1 ky tu.

    Quan trong (an toan - chong XSS): ket qua tra ve duoc chen THANG vao HTML
    trong template bang bo loc "| safe", nen moi byte in duoc phai duoc
    escape HTML (html.escape) truoc khi dua vao chuoi - du lieu giai ma duoc
    la noi dung TUY Y do nguoi dung dieu khien.
    """
    out = []
    for i, byte_val in enumerate(got_bytes):
        ch = chr(byte_val) if 32 <= byte_val < 127 else "."
        ch_escaped = html.escape(ch, quote=True)
        same = i < len(ref_bytes) and ref_bytes[i] == byte_val
        out.append(ch_escaped if same else f"<mark>{ch_escaped}</mark>")
    return "".join(out)


def _encrypt_all(key: bytes, pt: bytes) -> dict:
    """Ma hoa THAT CUNG mot plaintext bang ca 6 mode, moi mode tu sinh IV/nonce rieng."""
    state = {}
    for mode in ALL_MODES:
        if mode == "ecb":
            ct = cu.aes_ecb_encrypt(key, pt, pad=True)
            state[mode] = {"ct_hex": ct.hex()}
        elif mode == "cbc":
            iv = cu.random_bytes(16)
            ct = cu.aes_cbc_encrypt(key, iv, pt, pad=True)
            state[mode] = {"iv_hex": iv.hex(), "ct_hex": ct.hex()}
        elif mode == "cfb":
            iv = cu.random_bytes(16)
            ct = cu.aes_cfb_encrypt(key, iv, pt, segment_size=128)
            state[mode] = {"iv_hex": iv.hex(), "ct_hex": ct.hex()}
        elif mode == "ofb":
            iv = cu.random_bytes(16)
            ct = cu.aes_ofb_encrypt(key, iv, pt)
            state[mode] = {"iv_hex": iv.hex(), "ct_hex": ct.hex()}
        elif mode == "ctr":
            nonce = cu.random_bytes(16)
            ct = cu.aes_ctr_encrypt(key, nonce, pt)
            state[mode] = {"iv_hex": nonce.hex(), "ct_hex": ct.hex()}
        else:  # gcm
            nonce = cu.random_bytes(12)
            ct, tag = cu.aes_gcm_encrypt(key, nonce, pt)
            state[mode] = {"iv_hex": nonce.hex(), "ct_hex": ct.hex(), "tag_hex": tag.hex()}
    return state


def _decrypt_one(mode: str, key: bytes, mode_state: dict, pt_reference: bytes) -> dict:
    """
    Giai ma THAT 1 mode tu state hien tai (co the da bi "flip bit"), roi so
    sanh voi pt_reference de tinh so bit/byte/block bi anh huong THAT SU
    (khong hardcode).
    """
    try:
        ct = cu.from_hex(mode_state.get("ct_hex", ""))
        iv = cu.from_hex(mode_state["iv_hex"]) if mode_state.get("iv_hex") else None

        if mode == "ecb":
            back = cu.aes_ecb_decrypt(key, ct, unpad=True)
        elif mode == "cbc":
            back = cu.aes_cbc_decrypt(key, iv, ct, unpad=True)
        elif mode == "cfb":
            back = cu.aes_cfb_decrypt(key, iv, ct, segment_size=128)
        elif mode == "ofb":
            back = cu.aes_ofb_decrypt(key, iv, ct)
        elif mode == "ctr":
            back = cu.aes_ctr_decrypt(key, iv, ct)
        else:  # gcm
            tag = cu.from_hex(mode_state.get("tag_hex", ""))
            back = cu.aes_gcm_decrypt(key, iv, ct, tag)

        same_len = len(back) == len(pt_reference)
        if same_len:
            bits_changed = cu.hamming_distance(pt_reference, back)
            bytes_changed = sum(1 for x, y in zip(pt_reference, back) if x != y)
            blocks_changed = cu.count_differing_blocks(pt_reference, back)
        else:
            # Hiem gap: pad_len bi flip thanh 1 gia tri KHAC van "hop le ve
            # dinh dang" (1..16) va cac byte dem van tinh co trung ngau
            # nhien - khi do do dai sau unpad khac voi ban goc, khong the
            # so sanh bit-doi-bit truc tiep nua. Bao cao ro rang thay vi
            # hardcode/bo qua.
            bits_changed = bytes_changed = blocks_changed = None

        kind = "OK" if back == pt_reference else "SILENT_CHANGE"
        return {
            "ok": True, "kind": kind,
            "text": back.decode("utf-8", errors="replace"),
            "text_html": _byte_diff_html(pt_reference, back),
            "same_len": same_len, "out_len": len(back),
            "bits_changed": bits_changed, "bytes_changed": bytes_changed, "blocks_changed": blocks_changed,
        }
    except cu.LabCryptoError as e:
        return {"ok": False, "kind": e.kind, "error": str(e),
                "bits_changed": None, "bytes_changed": None, "blocks_changed": None}
    except Exception as e:
        return {"ok": False, "kind": "ERROR", "error": str(e),
                "bits_changed": None, "bytes_changed": None, "blocks_changed": None}


def _empty_state():
    return {mode: {"iv_hex": "", "ct_hex": "", "tag_hex": ""} for mode in ALL_MODES}


def _state_from_form(f):
    state = {}
    for mode in ALL_MODES:
        state[mode] = {
            "iv_hex": f.get(f"{mode}_iv_hex", ""),
            "ct_hex": f.get(f"{mode}_ct_hex", ""),
            "tag_hex": f.get(f"{mode}_tag_hex", ""),
        }
    return state


@bp.route("/", methods=["GET", "POST"])
def index():
    f = request.form
    message = f.get("message", DEFAULT_MESSAGE)
    action = f.get("action", "")

    key_hex = f.get("key_hex", "")
    state = _state_from_form(f) if key_hex else _empty_state()
    decrypt_result = None
    plaintext_flip_result = None

    # byte_idx/bit_idx den tu form - co the la bat ky chuoi nao, khong chi so
    # nguyen hop le. Parse AN TOAN ngay tu dau.
    try:
        byte_idx = int(f.get("byte_idx", "0") or 0)
        bit_idx = int(f.get("bit_idx", "0") or 0)
    except (TypeError, ValueError):
        flash("Chi so byte/bit phai la so nguyen hop le.", "error")
        return render_template(
            "lab05.html", active="lab05", message=message, key_hex=key_hex, state=state,
            modes=ALL_MODES, mode_registry=cu.MODE_REGISTRY,
            byte_idx=0, bit_idx=0, decrypt_result=None, plaintext_flip_result=None,
        )

    try:
        if action == "reset" or (action == "" and not key_hex):
            key_hex = ""
            state = _empty_state()

        elif action == "encrypt":
            key = cu.random_bytes(16)
            pt = message.encode("utf-8")
            new_state = _encrypt_all(key, pt)
            key_hex = key.hex()
            state = new_state
            flash("Da ma hoa thong diep bang ca 6 mode (ECB/CBC/CFB-128/OFB/CTR/GCM).", "ok")

        elif action.startswith("flip:"):
            # format: "flip:<mode>:<field>"  vd "flip:cbc:ct" / "flip:gcm:tag" / "flip:gcm:iv"
            _, mode, field = action.split(":", 2)
            field_key = f"{field}_hex"
            if mode not in state or not state[mode].get(field_key):
                flash("Chua co du lieu de sua - hay Encrypt truoc.", "error")
            else:
                state[mode][field_key] = _flip_bit_hex(state[mode][field_key], byte_idx, bit_idx)
                flash(f"Da dao bit {bit_idx} cua byte #{byte_idx} trong {mode.upper()}/{field}.", "ok")

        elif action == "decrypt":
            key = cu.from_hex(key_hex)
            pt_reference = message.encode("utf-8")
            results = {mode: _decrypt_one(mode, key, state[mode], pt_reference) for mode in ALL_MODES}
            decrypt_result = results

            db.save_experiment(
                lab=LAB, title=TITLE,
                inputs={"message_len": len(pt_reference), "byte_idx": byte_idx, "bit_idx": bit_idx},
                outputs={m: {"kind": r.get("kind"), "bits_changed": r.get("bits_changed"),
                              "bytes_changed": r.get("bytes_changed"), "blocks_changed": r.get("blocks_changed")}
                         for m, r in results.items()},
            )

        elif action == "flip_plaintext":
            # Kich ban KHAC HAN: sua 1 bit tren PLAINTEXT GOC TRUOC khi ma
            # hoa (khong phai tren ciphertext). Day KHONG phai loi truyen
            # tai - chi la mot ban ro khac - nen ma hoa lai TU DAU voi ca 6
            # mode va giai ma lai NGAY (khong tamper them), de chung minh
            # ca 6 mode deu giai ma CHINH XAC, khong co "loi lan truyen" nao.
            original_pt = message.encode("utf-8")
            modified_pt = cu.flip_bit(original_pt, byte_idx, bit_idx)
            key = cu.random_bytes(16)
            new_state = _encrypt_all(key, modified_pt)
            key_hex = key.hex()
            state = new_state

            results = {mode: _decrypt_one(mode, key, state[mode], modified_pt) for mode in ALL_MODES}
            diff_vs_original_bits = cu.hamming_distance(original_pt, modified_pt)
            plaintext_flip_result = {
                "byte_idx": byte_idx, "bit_idx": bit_idx,
                "diff_vs_original_bits": diff_vs_original_bits,
                "modified_text": modified_pt.decode("utf-8", errors="replace"),
                "results": results,
            }
            flash("Da ma hoa lai voi 1 bit doi trong PLAINTEXT GOC (truoc khi ma hoa) - day la mot ban ro KHAC, khong phai loi truyen tai.", "ok")
    except cu.LabCryptoError as e:
        flash(f"{e.kind}: {e}", "error")

    return render_template(
        "lab05.html", active="lab05", message=message, key_hex=key_hex, state=state,
        modes=ALL_MODES, mode_registry=cu.MODE_REGISTRY,
        byte_idx=byte_idx, bit_idx=bit_idx,
        decrypt_result=decrypt_result, plaintext_flip_result=plaintext_flip_result,
    )
