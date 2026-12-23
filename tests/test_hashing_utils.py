"""
test_hashing_utils.py
----------------------
Kiem tra Argon2id va SHA-512 crypt that su hoat dong dung (khong phai gia lap).
"""
from modules import hashing_utils as hu


def test_sha256_plain_deterministic():
    assert hu.sha256_plain("green") == hu.sha256_plain("green")


def test_sha256_salted_differs_with_different_salt():
    a = hu.sha256_salted("green", b"saltA123")
    b = hu.sha256_salted("green", b"saltB456")
    assert a != b


def test_shadow_hash_verify_correct_and_wrong():
    h = hu.make_shadow_hash("green")
    assert h.startswith("$6$")
    assert hu.verify_shadow_hash("green", h) is True
    assert hu.verify_shadow_hash("wrong", h) is False


def test_argon2_hash_is_randomized_and_verifies():
    h1, _ = hu.make_argon2_hash("green", time_cost=1, memory_cost=8 * 1024, parallelism=2)
    h2, _ = hu.make_argon2_hash("green", time_cost=1, memory_cost=8 * 1024, parallelism=2)
    assert h1 != h2, "Argon2id phai tu sinh salt ngau nhien - 2 lan goi phai ra 2 chuoi khac nhau"
    assert hu.verify_argon2_hash("green", h1) is True
    assert hu.verify_argon2_hash("wrong", h1) is False
