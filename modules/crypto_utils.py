"""
crypto_utils.py
---------------
Cac ham ma hoa/giai ma dung chung cho Lab 03, 04, 05, 06.

QUAN TRONG: tat ca phep AES o day deu goi thu vien PyCryptodome (da duoc kiem
chung, dung trong thuc te) - KHONG tu cai dat thuat toan AES. Day la yeu cau
bat buoc cua de tai.

Cac mode duoc dung (du 5 mode Block Cipher Modes of Operation da thuyet trinh,
cong them GCM nhu phan mo rong ve ma hoa co xac thuc):
- ECB  : moi khoi 16 byte ma hoa doc lap -> de lo pattern (minh hoa Lab 03)
- CBC  : moi khoi XOR voi khoi ma truoc do -> can IV ngau nhien, KHONG doan truoc duoc
- CFB-128 : dac diem "feedback" la CHINH BAN MA cua buoc truoc (segment_size=128,
         tuc 1 khoi AES day du moi lan) -> bien AES thanh stream cipher nhung
         van "tu phuc hoi" mot phan sau 1 khoi loi (xem Lab 05)
- OFB  : dac diem "feedback" la ĐAU RA cua E_K buoc truoc (KHONG phu thuoc
         ciphertext/plaintext) -> keystream co the tinh truoc, nhung neu
         IV bi tai su dung voi cung khoa thi toan bo keystream lap lai y
         het CTR (xem Lab 04)
- CTR  : bien AES thanh stream cipher bang bo dem (counter) -> can nonce/counter
         KHONG duoc trung lap voi cung 1 khoa (Lab 04)
- GCM  : CTR + xac thuc (Authentication Tag) -> phat hien du lieu bi sua (Lab 05, 06)

CFB/OFB/CTR la cac mode "stream-like": KHONG duoc ap dung PKCS#7 padding cho
chung mot cach khong can thiet (padding chi can thiet cho ECB/CBC, vi AES la
block cipher dung khoi 16 byte co dinh) - day la diem de sai thuong gap.
"""
import hashlib
import os

from Crypto.Cipher import AES
from Crypto.Util import Counter


class LabCryptoError(Exception):
    """Loi nghiep vu (vi du: do dai khoa sai, padding sai) - khac voi bug chuong trinh."""
    def __init__(self, message, kind="ERROR"):
        super().__init__(message)
        self.kind = kind  # "PARAM" | "LENGTH" | "PADDING" | "AUTH" | "ERROR"


BLOCK_SIZE = 16  # AES luon co kich thuoc khoi la 16 byte, bat ke do dai khoa


# ---------------------------------------------------------------- helpers --
def random_bytes(n):
    return os.urandom(n)


def to_hex(b: bytes) -> str:
    return b.hex()


def from_hex(s: str) -> bytes:
    s = s.strip().replace(" ", "")
    try:
        return bytes.fromhex(s)
    except ValueError:
        raise LabCryptoError(f"Chuoi hex khong hop le: {s[:40]}...", kind="PARAM")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hamming_distance(a: bytes, b: bytes) -> int:
    """So bit khac nhau giua 2 chuoi byte cung do dai (dung lai o Lab 05)."""
    if len(a) != len(b):
        raise LabCryptoError("Hai chuoi byte phai cung do dai de tinh Hamming distance", kind="LENGTH")
    total = 0
    for x, y in zip(a, b):
        total += bin(x ^ y).count("1")
    return total


def flip_bit(data: bytes, byte_idx: int, bit_idx: int) -> bytes:
    """
    Dao 1 bit trong 1 chuoi byte bat ky (dung cho ca ciphertext/tag/nonce VA
    plaintext truoc khi ma hoa - dung chung 1 ham, validate chat che vi day
    la du lieu tu form nguoi dung).
    """
    if not (0 <= byte_idx < len(data)):
        raise LabCryptoError(
            f"Byte #{byte_idx} nam ngoai pham vi hop le (0..{len(data) - 1}).", kind="PARAM"
        )
    if not (0 <= bit_idx <= 7):
        raise LabCryptoError(
            f"Bit #{bit_idx} khong hop le - chi so bit phai tu 0 den 7 (1 byte = 8 bit).", kind="PARAM"
        )
    out = bytearray(data)
    out[byte_idx] ^= (1 << bit_idx)
    return bytes(out)


def count_differing_blocks(a: bytes, b: bytes, block_size=BLOCK_SIZE) -> int:
    """
    Dem so khoi 16-byte KHAC NHAU giua 2 chuoi byte (dung lai o Lab 05 de do
    "muc do lan truyen loi": 1 bit sai trong ciphertext co the lam sai 1, 2
    hoac TOAN BO cac khoi phia sau tuy theo mode).
    Chi so sanh phan do dai chong len nhau (min length), cat bo phan du neu co.
    """
    n = min(len(a), len(b)) // block_size
    count = 0
    for i in range(n):
        start = i * block_size
        if a[start:start + block_size] != b[start:start + block_size]:
            count += 1
    return count


def count_repeated_blocks(data: bytes, block_size=BLOCK_SIZE) -> dict:
    """
    Dem so khoi 16-byte giong het nhau trong 1 chuoi byte.
    Dung de minh hoa "pattern leakage" cua ECB o Lab 03.
    """
    blocks = [data[i:i + block_size] for i in range(0, len(data), block_size)]
    full_blocks = [b for b in blocks if len(b) == block_size]
    distinct = len(set(full_blocks))
    total = len(full_blocks)
    repeated = total - distinct
    return {"total_blocks": total, "distinct_blocks": distinct, "repeated_blocks": repeated}


# ------------------------------------------------------------ PKCS7 pad ---
def pkcs7_pad(data: bytes, block_size=BLOCK_SIZE) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size=BLOCK_SIZE) -> bytes:
    if len(data) == 0 or len(data) % block_size != 0:
        raise LabCryptoError("Do dai ban ma khong phai boi so cua 16 byte", kind="LENGTH")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise LabCryptoError(f"Padding PKCS#7 khong hop le: byte cuoi = 0x{pad_len:02x}", kind="PADDING")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise LabCryptoError("Padding PKCS#7 khong hop le: cac byte dem khong giong nhau", kind="PADDING")
    return data[:-pad_len]


# -------------------------------------------------------- key validation --
def validate_key(key: bytes):
    if len(key) not in (16, 24, 32):
        raise LabCryptoError(
            f"Khoa AES phai dai 16/24/32 byte (AES-128/192/256), hien tai la {len(key)} byte",
            kind="PARAM",
        )


# ------------------------------------------------------------- ECB/CBC ----
def aes_ecb_encrypt(key: bytes, plaintext: bytes, pad=True) -> bytes:
    validate_key(key)
    data = pkcs7_pad(plaintext) if pad else plaintext
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)


def aes_ecb_decrypt(key: bytes, ciphertext: bytes, unpad=True) -> bytes:
    validate_key(key)
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise LabCryptoError("Do dai ban ma ECB khong phai boi so cua 16 byte", kind="LENGTH")
    cipher = AES.new(key, AES.MODE_ECB)
    data = cipher.decrypt(ciphertext)
    return pkcs7_unpad(data) if unpad else data


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes, pad=True) -> bytes:
    validate_key(key)
    if len(iv) != BLOCK_SIZE:
        raise LabCryptoError("IV cua CBC phai dai 16 byte", kind="PARAM")
    data = pkcs7_pad(plaintext) if pad else plaintext
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    return cipher.encrypt(data)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes, unpad=True) -> bytes:
    validate_key(key)
    if len(iv) != BLOCK_SIZE:
        raise LabCryptoError("IV cua CBC phai dai 16 byte", kind="PARAM")
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise LabCryptoError("Do dai ban ma CBC khong phai boi so cua 16 byte", kind="LENGTH")
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    data = cipher.decrypt(ciphertext)
    return pkcs7_unpad(data) if unpad else data


# ------------------------------------------------------------------ CTR ---
def _counter_from_nonce(nonce: bytes):
    """
    CTR trong PyCryptodome can mot doi tuong Counter 128-bit.
    O day dung toan bo 16 byte "nonce" nguoi dung nhap lam gia tri khoi dem
    ban dau (initial_value), giong cach OpenSSL `-ctr` lam viec.
    """
    if len(nonce) != BLOCK_SIZE:
        raise LabCryptoError("Nonce/counter ban dau cua CTR phai dai 16 byte", kind="PARAM")
    initial_value = int.from_bytes(nonce, byteorder="big")
    return Counter.new(128, initial_value=initial_value)


def aes_ctr_encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    validate_key(key)
    cipher = AES.new(key, AES.MODE_CTR, counter=_counter_from_nonce(nonce))
    return cipher.encrypt(plaintext)  # CTR la stream cipher: khong can padding


def aes_ctr_decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    validate_key(key)
    cipher = AES.new(key, AES.MODE_CTR, counter=_counter_from_nonce(nonce))
    return cipher.decrypt(ciphertext)  # CTR giai ma = ma hoa lai (cung phep XOR)


def aes_ctr_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Lay rieng keystream (dung de minh hoa XOR trong Lab 04)."""
    validate_key(key)
    cipher = AES.new(key, AES.MODE_CTR, counter=_counter_from_nonce(nonce))
    return cipher.encrypt(b"\x00" * length)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    n = min(len(a), len(b))
    return bytes(a[i] ^ b[i] for i in range(n))


# -------------------------------------------------------------- CFB-128 ---
# CFB: C_i = P_i XOR E_K(C_{i-1}), voi C_0 := IV. "feedback" o day la CHINH
# BAN MA cua khoi truoc, khong phai dau ra "thuan" cua E_K nhu OFB. De tai
# yeu cau dung segment_size=128 bit (= 1 khoi AES day du, khong phai CFB-8
# hay CFB-1 theo byte/bit rieng le) - PyCryptodome goi dung la "CFB-128".
def aes_cfb_encrypt(key: bytes, iv: bytes, plaintext: bytes, segment_size: int = 128) -> bytes:
    validate_key(key)
    if len(iv) != BLOCK_SIZE:
        raise LabCryptoError("IV cua CFB-128 phai dai 16 byte", kind="PARAM")
    cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=segment_size)
    return cipher.encrypt(plaintext)  # stream-like: KHONG can PKCS#7 padding


def aes_cfb_decrypt(key: bytes, iv: bytes, ciphertext: bytes, segment_size: int = 128) -> bytes:
    validate_key(key)
    if len(iv) != BLOCK_SIZE:
        raise LabCryptoError("IV cua CFB-128 phai dai 16 byte", kind="PARAM")
    cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=segment_size)
    return cipher.decrypt(ciphertext)


# ------------------------------------------------------------------ OFB ---
# OFB: O_i = E_K(O_{i-1}), voi O_0 := E_K(IV); C_i = P_i XOR O_i. "feedback"
# o day la DAU RA cua E_K buoc truoc - KHONG phu thuoc plaintext/ciphertext,
# nen keystream co the tinh truoc toan bo (khac CFB). HE QUA QUAN TRONG: neu
# IV bi TAI SU DUNG voi cung 1 khoa, O_1, O_2, ... lap lai Y HET lan truoc,
# dan den cung mot kieu lo lo plaintext C1 XOR C2 = P1 XOR P2 nhu CTR
# (minh hoa that su o Lab 04, khong chi noi suong).
def aes_ofb_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    validate_key(key)
    if len(iv) != BLOCK_SIZE:
        raise LabCryptoError("IV cua OFB phai dai 16 byte", kind="PARAM")
    cipher = AES.new(key, AES.MODE_OFB, iv=iv)
    return cipher.encrypt(plaintext)  # stream-like: KHONG can PKCS#7 padding


def aes_ofb_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    validate_key(key)
    if len(iv) != BLOCK_SIZE:
        raise LabCryptoError("IV cua OFB phai dai 16 byte", kind="PARAM")
    cipher = AES.new(key, AES.MODE_OFB, iv=iv)
    return cipher.decrypt(ciphertext)  # OFB giai ma = ma hoa lai (cung phep XOR)


# ------------------------------------------------------------------ GCM ---
def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b""):
    """
    Tra ve (ciphertext, tag). nonce chuan cua GCM la 96 bit (12 byte).
    PyCryptodome tu tinh Authentication Tag that su (khong gia lap).
    """
    validate_key(key)
    if len(nonce) != 12:
        raise LabCryptoError("Nonce cua GCM nen dai 12 byte (96 bit)", kind="PARAM")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    if aad:
        cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return ciphertext, tag


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b""):
    """
    Giai ma VA xac thuc that su bang cipher.verify(). Neu tag sai, PyCryptodome
    tu nem ValueError - day la co che chong gia mao that, khong phai mo phong.
    """
    validate_key(key)
    if len(nonce) != 12:
        raise LabCryptoError("Nonce cua GCM nen dai 12 byte (96 bit)", kind="PARAM")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    if aad:
        cipher.update(aad)
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise LabCryptoError("Authentication Failed - Tampering Detected", kind="AUTH")
    return plaintext


# ---------------------------------------------------- Mode summary table --
# Bang tong hop LY THUYET (khong phai so lieu do thuc nghiem tren may) ve 6
# mode, dung chung cho Lab 03 (dropdown + nhan mode), Lab 05 (bang tong hop
# cuoi trang) va Dashboard. Noi dung nay phan anh dac tinh ĐUOC CONG NHAN
# trong ly thuyet mat ma (vd. NIST SP 800-38A/D), KHONG phai ket qua do dac
# tren may cua nhom - cac Lab van tu do THEM so lieu thuc nghiem that (thoi
# gian, so block lap lai, so bit/byte bi anh huong, ...) de doi chieu.
MODE_REGISTRY = {
    "ecb": {
        "label": "ECB",
        "full_name": "Electronic Codebook",
        "needs_iv": False,
        "needs_pad": True,
        "principle": "Moi khoi 16-byte duoc ma hoa DOC LAP: C_i = E_K(P_i). Khong co buoc chaining/feedback nao ca.",
        "iv_nonce_role": "Khong can IV/nonce.",
        "parallel": "Co (ca ma hoa lan giai ma deu tinh song song duoc).",
        "random_access": "Co (giai ma rieng le tung khoi bat ky, khong can cac khoi khac).",
        "error_propagation": "1 bit sai trong ciphertext -> CHI khoi do bi sai hoan toan khi giai ma; cac khoi khac khong anh huong.",
        "pattern_hiding": "KHONG - khoi plaintext giong nhau luon cho ra khoi ciphertext giong nhau (lo pattern, xem Lab 03).",
        "confidentiality": "Yeu (lo cau truc/pattern du lieu).",
        "integrity_auth": "Khong co (khong tu phat hien du lieu bi sua).",
        "pros": "Don gian nhat, song song hoan toan, khong can quan ly IV.",
        "cons": "Lo pattern o du lieu co cau truc lap lai (anh, co so du lieu, ...).",
        "safe_use": "Hau nhu khong nen dung rieng cho du lieu thuc te (tru cac khoi ngau nhien, khong lap lai, vd 1 khoa ma hoa duy nhat).",
    },
    "cbc": {
        "label": "CBC",
        "full_name": "Cipher Block Chaining",
        "needs_iv": True,
        "needs_pad": True,
        "principle": "Moi khoi plaintext duoc XOR voi khoi CIPHERTEXT truoc do roi moi ma hoa: C_i = E_K(P_i XOR C_{i-1}), voi C_0 := IV.",
        "iv_nonce_role": "IV phai NGAU NHIEN va KHONG DOAN TRUOC DUOC cho moi lan ma hoa (khong bat buoc phai giu bi mat, nhung tai su dung/doan truoc IV co the mo duong cho mot so tan cong chon-ban-ro).",
        "parallel": "Ma hoa: KHONG (phai tuan tu, vi khoi sau phu thuoc ciphertext khoi truoc). Giai ma: CO (tinh song song duoc vi chi can C_{i-1} va C_i, ca hai deu da co san).",
        "random_access": "Chi giai ma: co (can co them khoi lien truoc). Ma hoa thi khong.",
        "error_propagation": "1 bit sai trong ciphertext khoi i -> khoi i giai ma SAI HOAN TOAN (do qua E_K/D_K) + khoi i+1 bi lech DUNG 1 BIT (do phep XOR voi C_i). Tu khoi i+2 tro di khong anh huong.",
        "pattern_hiding": "Co (voi IV ngau nhien, khoi plaintext giong nhau cho ra ciphertext khac nhau).",
        "confidentiality": "Tot (khi IV dung chuan).",
        "integrity_auth": "Khong co rieng (loi padding chi la loi DINH DANG, khong phai kiem tra toan ven - xem Lab 05).",
        "pros": "Pho bien, de hieu, an toan ve mat confidentiality khi dung dung IV.",
        "cons": "Khong song song duoc luc ma hoa; can MAC/GCM rieng de co integrity.",
        "safe_use": "Nen ket hop voi mot co che MAC rieng (Encrypt-then-MAC) hoac chuyen sang GCM.",
    },
    "cfb": {
        "label": "CFB-128",
        "full_name": "Cipher Feedback (segment size = 128 bit)",
        "needs_iv": True,
        "needs_pad": False,
        "principle": "Bien AES thanh stream cipher: O_i = E_K(C_{i-1}) voi C_0 := IV; C_i = P_i XOR O_i. Feedback dua vao bo ma hoa la CHINH BAN MA buoc truoc.",
        "iv_nonce_role": "IV phai NGAU NHIEN/KHONG DOAN TRUOC DUOC cho moi lan ma hoa (tuong tu CBC) - KHONG duoc tai su dung voi cung khoa cho du lieu khac.",
        "parallel": "Ma hoa: khong. Giai ma: co (tuong tu CBC, vi O_i chi phu thuoc C_{i-1} da biet).",
        "random_access": "Chi giai ma (can khoi lien truoc).",
        "error_propagation": "1 bit sai trong ciphertext khoi i -> khoi i giai ma sai (do XOR voi O_i) + khoi i+1 bi lech dung cac bit tuong ung (do O_{i+1}=E_K(C_i) voi C_i da bi sua). Tu khoi i+2 tro di khong anh huong - tuong tu CBC nhung co che gay sai khac nhau.",
        "pattern_hiding": "Co (voi IV hop le).",
        "confidentiality": "Tot (khi IV dung chuan).",
        "integrity_auth": "Khong co rieng.",
        "pros": "Khong can padding, co the ma hoa du lieu co do dai bat ky (streaming).",
        "cons": "Khong song song duoc luc ma hoa; khong co integrity rieng.",
        "safe_use": "Giong CBC: nen ket hop MAC rieng hoac dung GCM.",
    },
    "ofb": {
        "label": "OFB",
        "full_name": "Output Feedback",
        "needs_iv": True,
        "needs_pad": False,
        "principle": "Keystream duoc tinh TRUOC, doc lap voi du lieu: O_i = E_K(O_{i-1}) voi O_0 := E_K(IV); C_i = P_i XOR O_i.",
        "iv_nonce_role": "IV KHONG duoc TAI SU DUNG voi CUNG mot khoa cho 2 ban ro khac nhau - neu tai su dung, toan bo keystream lap lai y het, dan den C1 XOR C2 = P1 XOR P2 (hau qua giong het CTR khi nonce bi tai su dung, xem Lab 04). Khac CBC/CFB: yeu cau o day la DUY NHAT (unique) nghiem ngat hon la chi 'kho doan truoc'.",
        "parallel": "Ma hoa: khong (keystream phai tinh tuan tu tung buoc). Giai ma: khong (cung ly do). CO THE tinh truoc keystream TRUOC KHI co du lieu (pre-computable), nhung khong song song giua cac buoc.",
        "random_access": "Khong (phai tinh tuan tu tu dau de co duoc O_i).",
        "error_propagation": "1 bit sai trong ciphertext khoi i -> CHI dung 1 bit tuong ung o khoi i bi sai khi giai ma (vi keystream O_i khong phu thuoc ciphertext). Khong lan sang khoi khac - giong CTR.",
        "pattern_hiding": "Co (khi IV duy nhat).",
        "confidentiality": "Tot NEU IV khong bao gio tai su dung voi cung khoa; rat yeu neu vi pham dieu nay.",
        "integrity_auth": "Khong co - va vi loi chi anh huong dung 1 bit, ke tan cong co the sua chinh xac bit minh muon ma khong bi phat hien (giong CTR, xem Lab 05).",
        "pros": "Loi 1 bit khong lan truyen (tot cho kenh truyen nhieu loi bit); keystream tinh truoc duoc.",
        "cons": "Yeu cau IV duy nhat NGHIEM NGAT (khong chi kho doan truoc); khong co integrity; de bi tan cong 'bit-flipping' co chu dich.",
        "safe_use": "Chi an toan khi co co che dam bao IV khong bao gio lap lai voi cung khoa (vd dem/counter rieng); nen ket hop MAC.",
    },
    "ctr": {
        "label": "CTR",
        "full_name": "Counter",
        "needs_iv": True,
        "needs_pad": False,
        "principle": "Keystream = E_K(nonce || counter_i), voi counter tang dan; C_i = P_i XOR E_K(nonce||i). Day la gia tri khoi BAN DAU (initial_value) cho bo dem 128-bit.",
        "iv_nonce_role": "Cap (nonce, counter) DUNG CHO MOI KHOI khong duoc TAI SU DUNG voi cung 1 khoa - thuong dam bao bang cach: nonce ngau nhien/duy nhat MOI LAN MA HOA, roi counter tu dong tang cho tung khoi trong CUNG mot lan ma hoa. Neu toan bo cap (khoa, nonce ban dau) bi tai su dung giua 2 lan ma hoa khac nhau -> keystream trung lap y het OFB khi vi pham.",
        "parallel": "Co CA ma hoa lan giai ma (moi khoi tinh duoc doc lap chi can biet chi so counter cua no).",
        "random_access": "Co (giai ma truc tiep khoi bat ky ma khong can cac khoi khac, chi can biet counter tuong ung).",
        "error_propagation": "1 bit sai trong ciphertext khoi i -> CHI dung 1 bit tuong ung bi sai khi giai ma. Khong lan sang khoi khac.",
        "pattern_hiding": "Co (khi (nonce, counter) duy nhat).",
        "confidentiality": "Tot NEU (khoa, nonce, counter) khong bao gio lap lai; rat yeu neu vi pham (xem Lab 04).",
        "integrity_auth": "Khong co - de bi 'bit-flipping' co chu dich y het OFB.",
        "pros": "Song song hoan toan (ca 2 chieu), random access, khong can padding, loi khong lan truyen.",
        "cons": "Yeu cau (nonce, counter) duy nhat NGHIEM NGAT voi tung khoa; khong co integrity rieng.",
        "safe_use": "Rat pho bien trong thuc te (vd lam nen tang cho GCM) khi ket hop voi mot nonce duy nhat dang tin cay (vd bo dem message rieng) va mot co che MAC/authentication.",
    },
    "gcm": {
        "label": "GCM",
        "full_name": "Galois/Counter Mode (AEAD)",
        "needs_iv": True,
        "needs_pad": False,
        "principle": "Ve ban chat la CTR (khong padding, song song, random access) CONG THEM mot Authentication Tag duoc tinh bang phep nhan truong Galois (GHASH) tren ciphertext + Additional Authenticated Data (AAD).",
        "iv_nonce_role": "Nonce 96-bit (12 byte) KHONG duoc tai su dung voi cung 1 khoa (neu khong, vua lo keystream nhu CTR, VUA lam lo thong tin ve khoa xac thuc, nghiem trong hon CTR don thuan).",
        "parallel": "Co (ke thua tu CTR; GHASH cung tinh song song duoc).",
        "random_access": "Co (phan ma hoa), nhung can toan bo ciphertext+AAD de xac thuc Tag.",
        "error_propagation": "Ve mat du lieu: giong CTR (1 bit sai -> 1 bit sai tuong ung). Nhung GCM KHONG tra ve plaintext bi sai: neu Tag khong khop, toan bo thao tac giai ma bi TU CHOI (khong co plaintext nao duoc tra ve).",
        "pattern_hiding": "Co.",
        "confidentiality": "Tot (khi nonce duy nhat).",
        "integrity_auth": "CO - day la diem khac biet lon nhat so voi 5 mode con lai: phat hien 100% moi thay doi du nho (1 bit) tren ciphertext, tag, hoac AAD.",
        "pros": "Vua ma hoa vua xac thuc (AEAD) trong 1 buoc, song song, duoc dung rong rai (TLS 1.3, v.v.).",
        "cons": "Phai QUAN LY NONCE CUC KY CAN THAN (tai su dung nonce voi GCM la loi nghiem trong hang dau); Tag can duoc kiem tra TRUOC khi dung plaintext.",
        "safe_use": "Lua chon mac dinh duoc khuyen nghi cho hau het ung dung can ma hoa du lieu hien dai, mien la nonce duoc sinh/quan ly dung cach.",
    },
}

MODE_ORDER = ["ecb", "cbc", "cfb", "ofb", "ctr", "gcm"]
