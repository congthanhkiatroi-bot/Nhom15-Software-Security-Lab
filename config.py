"""
config.py
---------
Cau hinh chung cho toan bo ung dung. Doc gia tri tu bien moi truong (.env)
neu co, va dung gia tri mac dinh an toan khi khong co.

Sinh vien chi can sua file .env (copy tu .env.example), khong can sua file nay.
"""
import os
import secrets

# Thu doc file .env bang python-dotenv neu thu vien co san; neu khong co thi bo qua
# (ung dung van chay duoc voi gia tri mac dinh, chi la khong doc duoc .env).
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
RESULTS_DIR = os.path.join(BASE_DIR, "results")
EVIDENCE_DIR = os.path.join(BASE_DIR, "evidence")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(RESULTS_DIR, exist_ok=True)
os.makedirs(EVIDENCE_DIR, exist_ok=True)

# Duong dan file SQLite luu lich su thuc nghiem (khong lien quan den tai khoan that).
DATABASE_PATH = os.path.join(DATA_DIR, "experiments.sqlite3")

# Khoa ky session cookie cua Flask. KHONG phai khoa AES va khong dung trong
# bat ky phep ma hoa nao trong cac Lab - chi dung noi bo cho Flask.
# Kiem tra do dai toi thieu (16 ky tu = 128 bit) de tranh mot gia tri qua
# ngan/yeu duoc dat thu cong trong .env; neu qua ngan, bo qua va tu sinh
# ngau nhien thay vi dung thang mot khoa yeu.
_flask_secret_env = os.environ.get("FLASK_SECRET_KEY", "").strip()
SECRET_KEY_IS_EPHEMERAL = False
if _flask_secret_env and len(_flask_secret_env) >= 16:
    SECRET_KEY = _flask_secret_env
else:
    if _flask_secret_env:  # nguoi dung co dat nhung qua ngan - khong dung, canh bao
        print(
            f"[config] CANH BAO: FLASK_SECRET_KEY trong .env qua ngan "
            f"({len(_flask_secret_env)} ky tu, can toi thieu 16) - da bo qua va tu sinh khoa ngau nhien."
        )
    SECRET_KEY = secrets.token_hex(16)
    SECRET_KEY_IS_EPHEMERAL = True

DEBUG = os.environ.get("FLASK_DEBUG", "0") == "1"
PORT = int(os.environ.get("FLASK_PORT", "5000"))

# Duong dan toi file thuc thi John the Ripper. De trong de tu dong tim trong PATH.
JOHN_PATH = os.environ.get("JOHN_PATH", "").strip()

# Thoi gian toi da (giay) cho moi lan chay John the Ripper trong Lab 01, de
# trang trinh dien khong bi treo neu mat khau khong nam trong tu dien.
JOHN_TIMEOUT_SECONDS = 20

# Khoa ma hoa du lieu dung cho phien ban AN TOAN cua Lab 06 (AES-GCM).
# Doc tu bien moi truong DATA_ENCRYPTION_KEY (chuoi hex 64 ky tu = 32 byte,
# cho AES-256). KHONG duoc hardcode khoa that trong source code.
#
# Kiem tra DAY DU truoc khi dung: phai la hex hop le VA dung do dai (16, 24
# hoac 32 byte - 128/192/256-bit AES). Neu .env de trong, hoac gia tri co san
# bi loi dinh dang/do dai, KHONG duoc de ca ung dung crash luc khoi dong (mot
# loi .env khong duoc lam sap toan bo trang web) - thay vao do tu sinh 1 khoa
# ngau nhien MOI LAN KHOI DONG (chi ton tai trong phien lam viec hien tai) va
# canh bao ro rang tren giao dien kem ly do cu the.
_dek_hex = os.environ.get("DATA_ENCRYPTION_KEY", "").strip()
_dek_error = None
DATA_ENCRYPTION_KEY = None

if _dek_hex:
    try:
        _dek_bytes = bytes.fromhex(_dek_hex)
    except ValueError:
        _dek_error = (
            f"DATA_ENCRYPTION_KEY trong .env khong phai chuoi hex hop le "
            f"(do dai {len(_dek_hex)} ky tu)."
        )
    else:
        if len(_dek_bytes) not in (16, 24, 32):
            _dek_error = (
                f"DATA_ENCRYPTION_KEY trong .env co do dai {len(_dek_bytes)} byte - "
                "khong hop le cho AES (phai la 16, 24 hoac 32 byte, tuong ung 32/48/64 ky tu hex). "
                "Khuyen nghi dung 32 byte (64 ky tu hex) cho AES-256."
            )
        else:
            DATA_ENCRYPTION_KEY = _dek_bytes

if DATA_ENCRYPTION_KEY is not None:
    DATA_ENCRYPTION_KEY_IS_EPHEMERAL = False
    DATA_ENCRYPTION_KEY_ERROR = None
else:
    DATA_ENCRYPTION_KEY = secrets.token_bytes(32)
    DATA_ENCRYPTION_KEY_IS_EPHEMERAL = True
    DATA_ENCRYPTION_KEY_ERROR = _dek_error  # None neu ly do don gian la .env de trong

# Canh bao hien thi khi nguoi dung dung khoa/IV co dinh cho muc dich hoc tap.
FIXED_KEY_WARNING = (
    "Dang dung khoa/IV CO DINH chi phuc vu minh hoa va tai lap ket qua. "
    "He thong thuc te PHAI dung khoa bi mat ngau nhien va IV/nonce moi cho moi thong diep."
)
