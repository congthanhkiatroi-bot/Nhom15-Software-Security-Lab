"""
lab04_ctr_nonce.py
-------------------
Lab 04 - Keystream Reuse trong CTR va OFB (CTR Nonce Reuse + mo rong OFB).

CTR va OFB deu bien AES thanh stream cipher theo kieu C = P XOR keystream,
voi keystream = E_K(nonce||counter) (CTR) hoac keystream tinh tu IV qua
chuoi feedback O_i = E_K(O_{i-1}) (OFB). CA HAI deu co CUNG mot diem yeu
nghiem trong: neu HAI thong diep khac nhau dung CUNG mot (khoa, gia tri
sinh keystream), thi:

    C1 XOR C2 = (P1 XOR keystream) XOR (P2 XOR keystream) = P1 XOR P2

tuc la ke tan cong khong can biet khoa van tinh duoc P1 XOR P2 chi tu hai
ban ma - day la hau qua bao mat nghiem trong cua viec tai su dung dau vao
sinh keystream. Lab nay cho phep chon mode (CTR hoac OFB) de thuc nghiem
LAI chinh xac phep toan nay tren CA HAI, chung minh day la dac tinh chung
cua "stream cipher XOR voi keystream co the tai lap", khong phai rieng CTR.
Script nay tinh THAT phep XOR tren, khong hardcode ket qua.
"""
from flask import Blueprint, render_template, request

from modules import crypto_utils as cu, db

bp = Blueprint("lab04", __name__, template_folder="../templates")

LAB = "lab04"
TITLE = "Keystream Reuse (CTR & OFB)"

CIPHER_MODES = ["ctr", "ofb"]

DEFAULT_P1 = "TRANSFER 1000 USD TO ALICE ACCOUNT NUMBER 001122"
DEFAULT_P2 = "TRANSFER 50000 USD TO MALLORY ACCNT NUMBER 998877"


def _overlap(a: bytes, b: bytes):
    """
    Cat ca hai chuoi ve DUNG do dai NGAN HON (khong them byte 0 gia).
    Day la diem quan trong: neu them byte 0 vao ban ma ngan hon de "cho khop
    do dai", C1 XOR C2 o phan them vao se KHONG con bang P1 XOR P2 nua (vi
    phan keystream that cua ban ma dai hon van con nguyen o do), khien ket
    qua so sanh toan phan sai dù nonce DA bi tai su dung that. Vi vay chi so
    sanh phan hai ban ma THAT SU de chong len nhau.
    """
    n = min(len(a), len(b))
    return a[:n], b[:n]


def _encrypt(cipher_mode, key, nonce, pt):
    """Dispatch CTR hoac OFB - ca hai deu nhan 1 gia tri 16-byte lam dau vao sinh keystream."""
    if cipher_mode == "ofb":
        return cu.aes_ofb_encrypt(key, nonce, pt)
    return cu.aes_ctr_encrypt(key, nonce, pt)


@bp.route("/", methods=["GET", "POST"])
def index():
    result = None
    p1 = DEFAULT_P1
    p2 = DEFAULT_P2
    reuse_nonce = True
    cipher_mode = "ctr"

    if request.method == "POST":
        p1 = request.form.get("p1", DEFAULT_P1)
        p2 = request.form.get("p2", DEFAULT_P2)
        reuse_nonce = request.form.get("reuse_nonce") == "on"
        cipher_mode = request.form.get("cipher_mode", "ctr")
        if cipher_mode not in CIPHER_MODES:
            cipher_mode = "ctr"

        key = cu.random_bytes(16)
        nonce1 = cu.random_bytes(16)
        nonce2 = nonce1 if reuse_nonce else cu.random_bytes(16)

        p1_b = p1.encode("utf-8")
        p2_b = p2.encode("utf-8")

        c1 = _encrypt(cipher_mode, key, nonce1, p1_b)
        c2 = _encrypt(cipher_mode, key, nonce2, p2_b)

        c1_ov, c2_ov = _overlap(c1, c2)
        p1_ov, p2_ov = _overlap(p1_b, p2_b)

        xor_ciphertexts = cu.xor_bytes(c1_ov, c2_ov)
        xor_plaintexts = cu.xor_bytes(p1_ov, p2_ov)

        # Ket qua chi THAT SU bang nhau khi nonce bi tai su dung (reuse_nonce=True).
        recovered_matches = xor_ciphertexts == xor_plaintexts
        same_length = len(p1_b) == len(p2_b)

        # Neu tai su dung nonce: minh hoa "known-plaintext recovery" - vi ke tan
        # cong DA BIET TOAN BO P1 (known plaintext), ho tinh duoc keystream tai
        # tung vi tri: keystream = C1 XOR P1 = E_K(nonce||counter). Vi C2 dung
        # CUNG mot keystream (do nonce bi tai su dung), ho suy ra duoc:
        #     P2 = C2 XOR keystream = C2 XOR C1 XOR P1
        # KHONG can biet khoa K. Day la mot dang khoi phuc ban ro dua tren ban
        # ro da biet (known-plaintext attack), KHAC voi "crib dragging" (ky
        # thuat do dung khi chi biet MOT PHAN/doan ban ro nghi ngo va phai thu
        # truot doan do qua nhieu vi tri - o day ta biet TOAN BO P1 nen khong
        # can truot).
        # GIOI HAN QUAN TRONG: cach tinh nay chi cho ra duoc keystream tai
        # UNG VOI CAC VI TRI MA P1 CO DU LIEU. Neu P2 dai hon P1, phan DUOI cua
        # P2 (tu vi tri len(P1) tro di) KHONG THE khoi phuc duoc bang cach nay,
        # vi khong co keystream tuong ung da biet tai cac vi tri do - do la ly
        # do ham _overlap() chi so sanh/khoi phuc trong pham vi
        # min(len(P1), len(P2)) byte, khong phai toan bo P2.
        recovered_p2 = None
        recovered_p2_matches = None
        recoverable_len = None
        if reuse_nonce:
            recovered_p2_bytes = cu.xor_bytes(cu.xor_bytes(c1_ov, c2_ov), p1_ov)
            recovered_p2 = recovered_p2_bytes.decode("utf-8", errors="replace")
            recovered_p2_matches = recovered_p2_bytes == p2_b[: len(recovered_p2_bytes)]
            recoverable_len = len(recovered_p2_bytes)

        result = {
            "cipher_mode": cipher_mode,
            "cipher_mode_label": "OFB" if cipher_mode == "ofb" else "CTR",
            "key_hex": key.hex(),
            "nonce1_hex": nonce1.hex(),
            "nonce2_hex": nonce2.hex(),
            "reused": nonce1 == nonce2,
            "c1_hex": c1.hex(),
            "c2_hex": c2.hex(),
            "xor_ciphertexts_hex": xor_ciphertexts.hex(),
            "xor_plaintexts_hex": xor_plaintexts.hex(),
            "recovered_matches": recovered_matches,
            "recovered_p2": recovered_p2,
            "recovered_p2_matches": recovered_p2_matches,
            "recoverable_len": recoverable_len,
            "p2_len": len(p2_b),
            "same_length": same_length,
            "overlap_len": len(p1_ov),
        }

        db.save_experiment(
            lab=LAB, title=TITLE,
            inputs={"p1": p1, "p2": p2, "reuse_nonce": reuse_nonce, "cipher_mode": cipher_mode},
            outputs={"reused": result["reused"], "recovered_matches": recovered_matches,
                     "recovered_p2_matches": recovered_p2_matches},
        )

    return render_template("lab04.html", active="lab04", p1=p1, p2=p2,
                            reuse_nonce=reuse_nonce, cipher_mode=cipher_mode,
                            cipher_modes=CIPHER_MODES, result=result)
