"""
test_config_keys.py
---------------------
Kiem tra config.py validate dung do dai/dinh dang khoa (DATA_ENCRYPTION_KEY,
FLASK_SECRET_KEY) va KHONG BAO GIO crash ca ung dung chi vi gia tri trong
.env bi sai - luon roi ve mot khoa ngau nhien an toan kem co giai thich ro
rang (DATA_ENCRYPTION_KEY_ERROR), thay vi de loi lan truyen len toan bo app.

Moi test chay config.py trong MOT TIEN TRINH CON rieng (qua subprocess), vi
config.py doc bien moi truong va tinh toan gia tri khoa NGAY LUC IMPORT
MODULE - khong the "reload" an toan trong cung tien trinh test ma khong anh
huong cac test khac dang dung chung bien moi truong tien trinh.
"""
import os
import subprocess
import sys

_CHECK_SCRIPT = """
import config
print("EPHEMERAL=%s" % config.DATA_ENCRYPTION_KEY_IS_EPHEMERAL)
print("ERROR=%s" % config.DATA_ENCRYPTION_KEY_ERROR)
print("KEYLEN=%d" % len(config.DATA_ENCRYPTION_KEY))
print("SECRET_EPHEMERAL=%s" % config.SECRET_KEY_IS_EPHEMERAL)
"""

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run_with_env(extra_env: dict) -> dict:
    env = dict(os.environ)
    env.update(extra_env)
    # Dam bao .env that cua may dang chay test (neu co) khong anh huong ket qua.
    env["DATA_ENCRYPTION_KEY"] = extra_env.get("DATA_ENCRYPTION_KEY", "")
    env["FLASK_SECRET_KEY"] = extra_env.get("FLASK_SECRET_KEY", "")
    result = subprocess.run(
        [sys.executable, "-c", _CHECK_SCRIPT],
        cwd=_PROJECT_ROOT, env=env, capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 0, f"config.py crashed: {result.stderr}"
    out = {}
    for line in result.stdout.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            out[k] = v
    return out


def test_valid_32_byte_key_is_accepted():
    key_hex = os.urandom(32).hex()
    out = _run_with_env({"DATA_ENCRYPTION_KEY": key_hex})
    assert out["EPHEMERAL"] == "False"
    assert out["ERROR"] == "None"
    assert out["KEYLEN"] == "32"


def test_invalid_hex_falls_back_to_ephemeral_without_crashing():
    out = _run_with_env({"DATA_ENCRYPTION_KEY": "this is not hex at all!!"})
    assert out["EPHEMERAL"] == "True"
    assert "khong phai chuoi hex hop le" in out["ERROR"]
    assert out["KEYLEN"] == "32"  # van co 1 khoa ephemeral 32-byte hop le de dung tam


def test_wrong_length_key_falls_back_to_ephemeral_without_crashing():
    # Hex hop le nhung chi 10 byte - khong phai 16/24/32
    out = _run_with_env({"DATA_ENCRYPTION_KEY": os.urandom(10).hex()})
    assert out["EPHEMERAL"] == "True"
    assert "khong hop le cho AES" in out["ERROR"]


def test_empty_key_is_ephemeral_with_no_error_message():
    out = _run_with_env({"DATA_ENCRYPTION_KEY": ""})
    assert out["EPHEMERAL"] == "True"
    assert out["ERROR"] == "None"  # de trong khong phai la "loi", chi la chua cau hinh


def test_short_flask_secret_key_is_rejected_and_replaced():
    out = _run_with_env({"FLASK_SECRET_KEY": "abc"})
    assert out["SECRET_EPHEMERAL"] == "True"


def test_valid_flask_secret_key_is_accepted():
    out = _run_with_env({"FLASK_SECRET_KEY": "a" * 32})
    assert out["SECRET_EPHEMERAL"] == "False"
