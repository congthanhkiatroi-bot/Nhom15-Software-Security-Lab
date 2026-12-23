"""
test_crypto_utils.py
---------------------
Kiem tra AES-ECB/CBC/CTR/GCM dung cac test vector CHUAN (NIST/FIPS), khong
phai so lieu tu bia dat, va kiem tra cac tinh chat bat buoc (GCM phai tu choi
du lieu bi sua, PKCS7 phai phat hien padding sai, ...).
"""
from modules import crypto_utils as cu


# FIPS-197 Appendix C.1 - AES-128 mot khoi don
def test_aes128_single_block_fips197():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected_ct = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    ct = cu.aes_ecb_encrypt(key, pt, pad=False)
    assert ct == expected_ct
    assert cu.aes_ecb_decrypt(key, ct, unpad=False) == pt


# NIST SP 800-38A F.2.1 - AES-128-CBC
def test_aes128_cbc_nist_f2_1():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
    )
    expected_ct = bytes.fromhex(
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
    )
    ct = cu.aes_cbc_encrypt(key, iv, pt, pad=False)
    assert ct == expected_ct
    assert cu.aes_cbc_decrypt(key, iv, ct, unpad=False) == pt


# NIST SP 800-38A F.5.1 - AES-128-CTR (counter la 16 byte dung nhu trong code)
def test_aes128_ctr_nist_f5_1():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    init_counter = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    expected_ct = bytes.fromhex("874d6191b620e3261bef6864990db6ce")
    ct = cu.aes_ctr_encrypt(key, init_counter, pt)
    assert ct == expected_ct
    assert cu.aes_ctr_decrypt(key, init_counter, ct) == pt


def test_pkcs7_roundtrip_and_bad_padding_detected():
    data = b"short message"
    padded = cu.pkcs7_pad(data)
    assert len(padded) % 16 == 0
    assert cu.pkcs7_unpad(padded) == data

    corrupted = bytearray(padded)
    corrupted[-1] = 0x00  # 0x00 khong phai gia tri padding hop le (phai 1..16)
    try:
        cu.pkcs7_unpad(bytes(corrupted))
        assert False, "le ra phai nem LabCryptoError"
    except cu.LabCryptoError as e:
        assert e.kind == "PADDING"


def test_gcm_roundtrip_and_tamper_detection():
    key = cu.random_bytes(32)
    nonce = cu.random_bytes(12)
    pt = b"Lab 05 - integrity test message"
    ct, tag = cu.aes_gcm_encrypt(key, nonce, pt)
    assert cu.aes_gcm_decrypt(key, nonce, ct, tag) == pt

    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    try:
        cu.aes_gcm_decrypt(key, nonce, bytes(tampered), tag)
        assert False, "GCM le ra phai tu choi ban ma da bi sua"
    except cu.LabCryptoError as e:
        assert e.kind == "AUTH"


def test_ecb_same_plaintext_block_same_ciphertext_block():
    """Minh hoa chinh xac 'pattern leakage' cua ECB ma Lab 03 dua vao."""
    key = cu.random_bytes(16)
    block = b"REPEATEDBLOCK16!"  # dung 16 byte
    data = block * 4
    ct = cu.aes_ecb_encrypt(key, data, pad=False)
    blocks = [ct[i:i + 16] for i in range(0, len(ct), 16)]
    assert len(set(blocks)) == 1, "cung 1 khoi plaintext phai cho ra cung 1 khoi ciphertext trong ECB"


def test_ctr_nonce_reuse_reveals_plaintext_xor():
    """Dung chinh cong thuc ma Lab 04 minh hoa, kiem tra bang so lieu THAT."""
    key = cu.random_bytes(16)
    nonce = cu.random_bytes(16)
    p1 = b"AAAAAAAAAAAAAAAA"
    p2 = b"BBBBBBBBBBBBBBBB"
    c1 = cu.aes_ctr_encrypt(key, nonce, p1)
    c2 = cu.aes_ctr_encrypt(key, nonce, p2)
    assert cu.xor_bytes(c1, c2) == cu.xor_bytes(p1, p2)


def test_repeated_blocks_counter():
    data = (b"X" * 16) * 3 + (b"Y" * 16)
    stats = cu.count_repeated_blocks(data)
    assert stats["total_blocks"] == 4
    assert stats["distinct_blocks"] == 2
    assert stats["repeated_blocks"] == 2


def test_hamming_distance():
    assert cu.hamming_distance(b"\x00", b"\xff") == 8
    assert cu.hamming_distance(b"\x0f", b"\x00") == 4


# -------------------------- NIST SP 800-38A F.3.13 / F.4.1 (AES-128) ------
_NIST_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
_NIST_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
_NIST_PT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
)


def test_aes128_cfb128_nist_f3_13():
    expected_ct = bytes.fromhex(
        "3b3fd92eb72dad20333449f8e83cfb4a" "c8a64537a0b3a93fcde3cdad9f1ce58b"
    )
    ct = cu.aes_cfb_encrypt(_NIST_KEY, _NIST_IV, _NIST_PT, segment_size=128)
    assert ct == expected_ct
    assert cu.aes_cfb_decrypt(_NIST_KEY, _NIST_IV, ct, segment_size=128) == _NIST_PT


def test_aes128_ofb_nist_f4_1():
    expected_ct = bytes.fromhex(
        "3b3fd92eb72dad20333449f8e83cfb4a" "7789508d16918f03f53c52dac54ed825"
    )
    ct = cu.aes_ofb_encrypt(_NIST_KEY, _NIST_IV, _NIST_PT)
    assert ct == expected_ct
    assert cu.aes_ofb_decrypt(_NIST_KEY, _NIST_IV, ct) == _NIST_PT


def test_cfb_and_ofb_do_not_need_padding_and_preserve_exact_length():
    """Yeu cau: khong duoc ap dung PKCS#7 mot cach khong can thiet cho CFB/OFB/CTR."""
    key = cu.random_bytes(16)
    iv = cu.random_bytes(16)
    pt = b"not a multiple of 16 bytes!"  # 27 byte, KHONG phai boi so cua 16
    for ct in (
        cu.aes_cfb_encrypt(key, iv, pt),
        cu.aes_ofb_encrypt(key, iv, pt),
        cu.aes_ctr_encrypt(key, iv, pt),
    ):
        assert len(ct) == len(pt), "stream-like mode khong duoc them padding"


def test_ofb_iv_reuse_leaks_plaintext_xor_like_ctr():
    """
    Yeu cau: OFB co cung diem yeu voi CTR khi IV bi tai su dung - C1 XOR C2 =
    P1 XOR P2, tinh THAT bang crypto_utils, khong hardcode.
    """
    key = cu.random_bytes(16)
    iv = cu.random_bytes(16)
    p1 = b"AAAAAAAAAAAAAAAA"
    p2 = b"BBBBBBBBBBBBBBBB"
    c1 = cu.aes_ofb_encrypt(key, iv, p1)
    c2 = cu.aes_ofb_encrypt(key, iv, p2)  # IV TAI SU DUNG
    assert cu.xor_bytes(c1, c2) == cu.xor_bytes(p1, p2)


def test_count_differing_blocks():
    a = (b"X" * 16) * 3
    b = (b"X" * 16) * 2 + (b"Y" * 16)
    assert cu.count_differing_blocks(a, b) == 1
    assert cu.count_differing_blocks(a, a) == 0


def test_flip_bit_validates_range():
    data = b"ABCDEFGH"
    flipped = cu.flip_bit(data, 0, 0)
    assert flipped != data
    assert len(flipped) == len(data)
    try:
        cu.flip_bit(data, 99, 0)
        assert False, "phai nem LabCryptoError khi byte_idx vuot qua"
    except cu.LabCryptoError as e:
        assert e.kind == "PARAM"
    try:
        cu.flip_bit(data, 0, 42)
        assert False, "phai nem LabCryptoError khi bit_idx ngoai 0..7"
    except cu.LabCryptoError as e:
        assert e.kind == "PARAM"


def test_mode_registry_covers_all_six_modes():
    assert set(cu.MODE_REGISTRY.keys()) == {"ecb", "cbc", "cfb", "ofb", "ctr", "gcm"}
    required_keys = {
        "label", "needs_iv", "needs_pad", "principle", "parallel", "random_access",
        "error_propagation", "pattern_hiding", "confidentiality", "integrity_auth",
        "pros", "cons", "safe_use",
    }
    for mode, info in cu.MODE_REGISTRY.items():
        missing = required_keys - set(info.keys())
        assert not missing, f"{mode} thieu truong {missing}"
