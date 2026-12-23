"""
hashing_utils.py
----------------
Cac ham bam mat khau dung chung cho Lab 01, 02, 06.

- sha512_crypt (passlib) : dinh dang "$6$salt$hash" giong /etc/shadow that -
  dung lam du lieu dau vao cho John the Ripper (Lab 01), va de so sanh voi
  Argon2id (Lab 02).
- SHA-256 "thuan" (hashlib) : minh hoa vi sao hash don thuan KHONG phu hop de
  luu mat khau (khong co salt, qua nhanh -> de bi do bang ban).
- Argon2id (argon2-cffi) : thuat toan bam mat khau hien dai, co salt ngau
  nhien tu dong, co the dieu chinh do "ton kem" (time_cost / memory_cost).

Tat ca deu la thu vien that, khong tu viet thuat toan bam.
"""
import hashlib
import os
import time

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from passlib.hash import sha512_crypt


# ---------------------------------------------------------- SHA-512 crypt --
def make_shadow_hash(password: str, rounds: int = 5000) -> str:
    """
    Tao hash dang $6$rounds=...$salt$hash (SHA-512 crypt), giong cot thu 2
    trong /etc/shadow that. rounds=5000 la gia tri mac dinh tren nhieu he
    thong Linux (giong vi du trong tai lieu giang vien).
    """
    return sha512_crypt.using(rounds=rounds).hash(password)


def verify_shadow_hash(password: str, hash_str: str) -> bool:
    try:
        return sha512_crypt.verify(password, hash_str)
    except ValueError:
        return False


# ------------------------------------------------------- SHA-256 (yeu) ----
def sha256_plain(password: str) -> str:
    """Bam SHA-256 THUAN, khong salt - chi de MINH HOA vi sao cach nay khong an toan."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def sha256_salted(password: str, salt: bytes) -> str:
    """SHA-256 + salt thu cong - van khong phu hop luu mat khau vi SHA-256 qua nhanh,
    nhung dung de minh hoa tai sao hai nguoi dung cung mat khau co the co hash khac nhau."""
    return hashlib.sha256(salt + password.encode("utf-8")).hexdigest()


def time_sha256(password: str, iterations: int = 1) -> float:
    """Do thoi gian bam SHA-256 nhieu lan, dung de so sanh toc do voi Argon2id."""
    start = time.perf_counter()
    h = password.encode("utf-8")
    for _ in range(iterations):
        h = hashlib.sha256(h).digest()
    return time.perf_counter() - start


# --------------------------------------------------------------- Argon2id --
def make_argon2_hash(password: str, time_cost=3, memory_cost=65536, parallelism=4) -> tuple[str, float]:
    """
    Bam mat khau bang Argon2id that su. Tra ve (hash_string, so_giay_da_dung).
    memory_cost tinh theo KiB (65536 KiB = 64 MiB).
    """
    hasher = PasswordHasher(time_cost=time_cost, memory_cost=memory_cost, parallelism=parallelism)
    start = time.perf_counter()
    h = hasher.hash(password)
    elapsed = time.perf_counter() - start
    return h, elapsed


def verify_argon2_hash(password: str, hash_str: str) -> bool:
    hasher = PasswordHasher()
    try:
        hasher.verify(hash_str, password)
        return True
    except VerifyMismatchError:
        return False
    except Exception:
        return False
