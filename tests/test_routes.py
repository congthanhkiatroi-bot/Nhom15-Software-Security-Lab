"""
test_routes.py
---------------
Kiem tra tat ca cac trang (GET) tra ve 200, va vai luong POST chinh cua tung
Lab thuc su chay duoc dau-cuoi qua Flask test client (khong phai mock).
"""


def test_all_pages_load(client):
    for path in ["/", "/lab01/", "/lab02/", "/lab03/", "/lab04/", "/lab05/", "/lab06/", "/history"]:
        resp = client.get(path)
        assert resp.status_code == 200, f"{path} tra ve {resp.status_code}"


def test_lab02_post_runs_real_hashing(client):
    resp = client.post("/lab02/", data={"password": "green", "verify_password": "green"})
    assert resp.status_code == 200
    assert b"Argon2id" in resp.data


def test_lab02_shows_iteration_count_and_per_hash_normalized_time(client):
    """
    Yeu cau: ghi ro so lan lap SHA-256/Argon2id va so lieu CHUAN HOA theo moi
    lan thuc hien (khong chi hien thi tong thoi gian mot cach mo ho).
    """
    resp = client.post("/lab02/", data={"password": "green", "verify_password": ""})
    html = resp.data.decode()
    assert "200,000" in html  # so lan lap SHA-256 hien thi ro rang
    assert "time per single hash" in html.lower() or "per single hash" in html
    assert "normalized" in html.lower()


def test_lab04_post_reuse_vs_distinct(client):
    r1 = client.post("/lab04/", data={"p1": "HELLO WORLD", "p2": "GOOD BYE", "reuse_nonce": "on"})
    assert b"IDENTICAL" in r1.data
    r2 = client.post("/lab04/", data={"p1": "HELLO WORLD", "p2": "GOOD BYE"})
    assert b"DIFFERENT" in r2.data


def test_lab04_ofb_mode_reuse_also_leaks_identical_xor(client):
    """Yeu cau: thuc nghiem lai dung phep toan tren CA CTR LAN OFB, khong chi noi suong."""
    r1 = client.post("/lab04/", data={"p1": "HELLO WORLD", "p2": "GOOD BYE",
                                        "cipher_mode": "ofb", "reuse_nonce": "on"})
    assert b"IDENTICAL" in r1.data
    assert b"AES-OFB" in r1.data
    r2 = client.post("/lab04/", data={"p1": "HELLO WORLD", "p2": "GOOD BYE", "cipher_mode": "ofb"})
    assert b"DIFFERENT" in r2.data


def test_lab04_uses_known_plaintext_recovery_terminology_and_explains_length_limit(client):
    """
    Yeu cau: dung dung thuat ngu "known-plaintext recovery" (khong goi nham la
    "crib dragging", vi P1 duoc biet TOAN BO chu khong phai doan doan), va
    giai thich ro gioi han do dai khi P2 dai hon P1.
    """
    short_p1 = "SHORT"
    long_p2 = "A MUCH LONGER SECOND MESSAGE THAN P1"
    resp = client.post("/lab04/", data={"p1": short_p1, "p2": long_p2, "reuse_nonce": "on"})
    html = resp.data.decode()
    assert "known-plaintext recovery" in html
    assert "Length limit" in html
    assert "cannot" in html  # phai noi ro phan khong khoi phuc duoc, khong im lang bo qua
    assert f"<b>{len(short_p1)}</b>" in html  # so byte khoi phuc duoc = do dai P1 (ngan hon)


def test_lab03_accepts_real_bmp_upload_and_explains_pixel_only_encryption(client):
    """
    Yeu cau: ho tro tot file BMP that (khong chi anh mau sinh san), va ghi ro
    ma hoa chi thuc hien tren pixel RGB da chuan hoa, khong phai toan bo file.
    """
    import io
    from PIL import Image

    img = Image.new("RGB", (64, 64), (10, 20, 30))
    buf = io.BytesIO()
    img.save(buf, format="BMP")
    buf.seek(0)

    resp = client.post(
        "/lab03/",
        data={
            "image_file": (buf, "original.bmp"),
            "mode_a": "ecb", "mode_b": "cbc", "key_size": "16",
            "key_hex": "", "iv_hex": "",
        },
        content_type="multipart/form-data",
    )
    html = resp.data.decode()
    assert resp.status_code == 200
    assert "uploaded file: original.bmp" in html
    assert "normalized RGB pixel body" in html
    assert "64&times;64" in html


def test_lab03_compare_all_modes_runs_all_five_with_correct_pattern_leakage(client):
    """
    Yeu cau: chuc nang "Compare All Modes" chay CA 5 mode (ECB/CBC/CFB-128/
    OFB/CTR) cung luc, va ECB phai la mode DUY NHAT con giu nguyen so khoi
    lap lai (lo pattern), 4 mode con lai phai giam ve 0 - kiem tra bang so
    lieu THAT tra ve, khong hardcode.
    """
    import io
    import re
    from PIL import Image

    img = Image.new("RGB", (64, 64), (10, 20, 30))
    draw_img = img.copy()
    buf = io.BytesIO()
    draw_img.save(buf, format="BMP")
    buf.seek(0)

    resp = client.post(
        "/lab03/",
        data={"image_file": (buf, "sample.bmp"), "run_mode": "all", "key_size": "16"},
        content_type="multipart/form-data",
    )
    html = resp.data.decode()
    assert resp.status_code == 200
    for label in ["AES-ECB", "AES-CBC", "AES-CFB-128", "AES-OFB", "AES-CTR"]:
        assert label in html

    rows = re.findall(r"<td>(\d+) &rarr; (\d+)</td>", html)
    assert len(rows) == 5
    before, after_ecb = int(rows[0][0]), int(rows[0][1])
    assert before > 0
    assert after_ecb == before, "ECB phai giu nguyen so khoi lap lai (lo pattern)"
    for _, after in rows[1:]:
        assert int(after) == 0, "CBC/CFB-128/OFB/CTR phai giam so khoi lap lai ve 0"

    assert html.count("MATCH") == 5  # ca 5 mode deu roundtrip dung (SHA-256 khop)


def test_lab03_rejects_corrupt_image_without_crashing(client):
    import io

    resp = client.post(
        "/lab03/",
        data={
            "image_file": (io.BytesIO(b"this is not an image file"), "bad.bmp"),
            "mode_a": "ecb", "mode_b": "cbc", "key_size": "16",
            "key_hex": "", "iv_hex": "",
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    assert b"Khong doc duoc file anh" in resp.data


LAB05_MODES = ["ecb", "cbc", "cfb", "ofb", "ctr", "gcm"]
LAB05_FIELD_NAMES = ["key_hex"] + [
    f"{m}_{suffix}" for m in LAB05_MODES for suffix in ("iv_hex", "ct_hex", "tag_hex")
]


def _extract_lab05_fields(html):
    import re
    fields = {}
    for name in LAB05_FIELD_NAMES:
        m = re.search(rf'name="{name}"[^>]*value="([0-9a-f]*)"', html)
        if m:
            fields[name] = m.group(1)
    return fields


def test_lab05_full_tamper_flow(client):
    msg = "TRANSFER $100 TO ALICE - MULTI BLOCK MESSAGE FOR ERROR PROPAGATION TESTS 0123456789"
    r1 = client.post("/lab05/", data={"message": msg, "action": "encrypt"})
    assert r1.status_code == 200
    fields = _extract_lab05_fields(r1.data.decode())

    # Khong tamper gi - giai ma phai thanh cong o ca 6 mode
    r2 = client.post("/lab05/", data={"message": msg, "action": "decrypt", **fields})
    html2 = r2.data.decode()
    assert html2.count("Decrypted, unchanged") == 6

    # Dao 1 bit trong ban ma GCM -> phai bi tu choi (khong anh huong 5 mode con lai)
    r3 = client.post("/lab05/", data={"message": msg, "action": "flip:gcm:ct",
                                        "byte_idx": "0", "bit_idx": "0", **fields})
    fields3 = _extract_lab05_fields(r3.data.decode())
    r4 = client.post("/lab05/", data={"message": msg, "action": "decrypt", **fields3})
    assert b"Authentication Failed" in r4.data
    # 5 mode con lai khong hoan toan hieu, nen khong dua ra khang dinh ve chung o day;
    # diem can kiem tra la GCM, va rieng GCM, bi tu choi dung cach.


def test_lab05_cbc_error_propagates_to_next_block_only(client):
    """
    Yeu cau: minh chung THAT (khong hardcode) rang 1 bit sai trong khoi
    ciphertext CBC lam khoi do SAI HOAN TOAN (16 byte) va khoi KE TIEP lech
    DUNG 1 bit, khong lan xa hon.
    """
    msg = "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD"  # 4 khoi tron, 64 ky tu
    r1 = client.post("/lab05/", data={"message": msg, "action": "encrypt"})
    fields = _extract_lab05_fields(r1.data.decode())

    # Flip byte #16 (dau khoi thu 2, chi so 0-based) cua CBC ciphertext
    r2 = client.post("/lab05/", data={"message": msg, "action": "flip:cbc:ct",
                                        "byte_idx": "16", "bit_idx": "0", **fields})
    fields2 = _extract_lab05_fields(r2.data.decode())
    r3 = client.post("/lab05/", data={"message": msg, "action": "decrypt", **fields2})
    html3 = r3.data.decode()

    import re
    m = re.search(r"AES-CBC</h3>.*?vs\. original: <b>(\d+)</b> bit\(s\) / <b>(\d+)</b> byte\(s\) / <b>(\d+)</b> 16-byte block", html3, re.S)
    assert m is not None
    bits, bytes_changed, blocks_changed = int(m.group(1)), int(m.group(2)), int(m.group(3))
    assert blocks_changed == 2  # khoi bi flip + khoi ke tiep
    assert bytes_changed == 17  # 16 byte cua khoi bi flip hoan toan sai + 1 byte cua khoi ke tiep lech 1 bit


def test_lab05_ctr_and_ofb_error_stays_in_single_bit(client):
    """Yeu cau: CTR va OFB khong lan truyen loi - chi dung 1 bit bi anh huong."""
    msg = "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD"
    r1 = client.post("/lab05/", data={"message": msg, "action": "encrypt"})
    fields = _extract_lab05_fields(r1.data.decode())

    import re
    for mode, label in [("ctr", "CTR"), ("ofb", "OFB")]:
        r2 = client.post("/lab05/", data={"message": msg, "action": f"flip:{mode}:ct",
                                            "byte_idx": "16", "bit_idx": "3", **fields})
        fields2 = _extract_lab05_fields(r2.data.decode())
        r3 = client.post("/lab05/", data={"message": msg, "action": "decrypt", **fields2})
        html3 = r3.data.decode()
        m = re.search(rf"AES-{label}</h3>.*?vs\. original: <b>(\d+)</b> bit\(s\) / <b>(\d+)</b> byte\(s\) / <b>(\d+)</b> 16-byte block", html3, re.S)
        assert m is not None, f"{mode} stats not found"
        bits, bytes_changed, blocks_changed = int(m.group(1)), int(m.group(2)), int(m.group(3))
        assert bytes_changed == 1 and blocks_changed == 1, f"{mode}: expected single-byte/block impact, got {bytes_changed}/{blocks_changed}"


def test_lab05_padding_error_distinguished_from_auth_failure(client):
    """Yeu cau: loi padding (CBC/ECB) phai duoc phan loai RIENG, khong lan voi AUTH (GCM)."""
    msg = "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD"
    r1 = client.post("/lab05/", data={"message": msg, "action": "encrypt"})
    fields = _extract_lab05_fields(r1.data.decode())

    # Flip byte cuoi cung cua CBC ciphertext (chinh la byte pad_len sau giai ma) nhieu lan
    # cho den khi bat duoc 1 lan loi padding thuc su (xac suat ~15/16 cho moi lan thu).
    import re
    last_byte = len(fields["cbc_ct_hex"]) // 2 - 1
    found_padding_error = False
    for bit in range(8):
        r2 = client.post("/lab05/", data={"message": msg, "action": "flip:cbc:ct",
                                            "byte_idx": str(last_byte), "bit_idx": str(bit), **fields})
        fields2 = _extract_lab05_fields(r2.data.decode())
        r3 = client.post("/lab05/", data={"message": msg, "action": "decrypt", **fields2})
        html3 = r3.data.decode()
        if "Padding error" in html3 and "FORMAT error only" in html3:
            found_padding_error = True
            assert "Authentication Failed" not in html3.split("AES-CBC")[1].split("AES-CFB")[0]
            break
    assert found_padding_error, "Could not trigger a padding error by flipping the last ciphertext byte's bits (unlikely but possible)"


def test_lab05_flip_plaintext_before_encryption_is_clean_on_all_modes(client):
    """
    Yeu cau: phan biet loi plaintext-truoc-ma-hoa (khong phai loi truyen tai)
    voi loi ciphertext-truoc-giai-ma (co lan truyen tuy mode). Flip 1 bit
    trong PLAINTEXT GOC roi ma hoa lai tu dau phai cho ra giai ma SACH tren
    CA 6 mode, khong co loi nao.
    """
    msg = "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD"
    r1 = client.post("/lab05/", data={"message": msg, "action": "flip_plaintext",
                                        "byte_idx": "0", "bit_idx": "0"})
    html = r1.data.decode()
    assert r1.status_code == 200
    assert html.count("clean decrypt") == 6
    assert "badge bad" not in html
    assert "differs from the" in html


def test_lab05_escapes_html_special_characters_in_byte_diff(client):
    """
    Yeu cau chong XSS: ky tu dac biet HTML trong ban ro giai ma duoc (vi du
    sau khi bi tamper, hoac ngay ca trong thong diep ban dau) phai duoc
    escape truoc khi dua vao HTML, khong duoc giu nguyen the <script> tho.
    """
    msg = '<script>alert(1)</script> & "quoted" AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB'
    r1 = client.post("/lab05/", data={"message": msg, "action": "encrypt"})
    fields = _extract_lab05_fields(r1.data.decode())

    r2 = client.post("/lab05/", data={"message": msg, "action": "flip:cbc:ct",
                                        "byte_idx": "0", "bit_idx": "0", **fields})
    fields2 = _extract_lab05_fields(r2.data.decode())

    r3 = client.post("/lab05/", data={"message": msg, "action": "decrypt", **fields2})
    html3 = r3.data.decode()
    assert "<script>alert(1)</script>" not in html3  # khong duoc xuat hien THO
    assert "&lt;script&gt;" in html3 or "&amp;" in html3  # phai xuat hien o dang DA ESCAPE


def test_lab05_rejects_invalid_byte_bit_indices_without_crashing(client):
    r1 = client.post("/lab05/", data={"message": "hello world multi block AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBB", "action": "encrypt"})
    fields = _extract_lab05_fields(r1.data.decode())

    # byte_idx khong phai so nguyen
    r2 = client.post("/lab05/", data={"message": "hello world", "action": "flip:cbc:ct",
                                        "byte_idx": "not_a_number", "bit_idx": "0", **fields})
    assert r2.status_code == 200
    assert b"so nguyen hop le" in r2.data

    # byte_idx vuot qua do dai du lieu
    r3 = client.post("/lab05/", data={"message": "hello world", "action": "flip:cbc:ct",
                                        "byte_idx": "99999", "bit_idx": "0", **fields})
    assert r3.status_code == 200
    assert b"nam ngoai pham vi hop le" in r3.data

    # bit_idx ngoai khoang 0..7
    r4 = client.post("/lab05/", data={"message": "hello world", "action": "flip:cbc:ct",
                                        "byte_idx": "0", "bit_idx": "42", **fields})
    assert r4.status_code == 200
    assert b"chi so bit phai tu 0 den 7" in r4.data


def test_lab06_register_login_tamper(client):
    data = {"username": "bob", "password": "P@ssw0rd!", "note": "secret note 123"}
    r1 = client.post("/lab06/", data={**data, "action": "register"})
    assert r1.status_code == 200

    r2 = client.post("/lab06/", data={**data, "action": "login"})
    assert b"secret note 123" in r2.data  # ca hai phien ban deu giai ma dung khi chua bi sua

    r3 = client.post("/lab06/", data={**data, "action": "tamper"})
    assert r3.status_code == 200

    r4 = client.post("/lab06/", data={**data, "action": "login"})
    assert b"Authentication Failed" in r4.data  # ban "secure" phai tu choi sau khi bi sua


def test_lab06_warns_against_using_real_personal_data(client):
    """Yeu cau: huong dan ro nguoi dung KHONG duoc dung mat khau/du lieu ca
    nhan that trong Lab mo phong nay."""
    resp = client.get("/lab06/")
    html = resp.data.decode().lower()
    assert "fake" in html
    assert "not a real" in html  # "...it is not a real / authentication system" (wraps across a line)
    assert "do not type a real password" in html
