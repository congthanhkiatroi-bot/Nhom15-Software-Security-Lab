"""
image_utils.py
--------------
Ho tro Lab 03: tach rieng PHAN DU LIEU DIEM ANH (pixel body) khoi sieu du
lieu anh (kich thuoc, dinh dang) de chi ma hoa phan du lieu that su.

Dung thu vien Pillow (PIL) de doc/ghi anh - Pillow da tu xu ly dung dinh
dang BMP/PNG/JPG, nen khong can tu viet parser BMP thu cong (giam rui ro
sai sot khi xu ly byte header). Diem quan trong can lam dung: CHI phan
"tobytes()" (du lieu pixel tho, dang RGB) moi duoc dua vao AES - kich
thuoc (width, height) duoc giu lai rieng de dung lai khi hien thi va khi
ghi ra file BMP ket qua.
"""
import base64
import io

from PIL import Image, ImageDraw


class UnsupportedImageError(Exception):
    """Pillow khong doc duoc file anh (dinh dang khong ho tro, file hong, v.v.)."""


# Nguong kich thuoc TRUOC KHI thu nho - du lon de chua hau het anh BMP mau
# dung trong bai lab mat ma (vd 256x256, 512x512) MA KHONG can resize, tranh
# lam mat du lieu pixel chinh xac cua anh goc (quan trong cho thi nghiem dem
# block lap lai - resize bang noi suy se lam mo di cac vung mau dong nhat).
MAX_DISPLAY_WIDTH = 900


def load_image_any(file_bytes: bytes) -> Image.Image:
    """
    Doc BMP/PNG/JPG bang Pillow, luon CHUAN HOA ve dinh dang pixel RGB 24-bit
    (bo kenh alpha neu co, bo bang mau palette neu la BMP 8-bit, v.v.) - day
    chinh la buoc "chuan hoa du lieu pixel RGB" duoc nhac toi trong de tai:
    AES chi ma hoa phan .tobytes() cua anh SAU KHI da chuan hoa nay (phan du
    lieu diem anh tho), KHONG ma hoa nguyen file BMP/PNG goc (vi file goc con
    co header + co the co nen/bang mau rieng, khong phai la chuoi byte "phang"
    ma mot cipher block co the xu ly truc tiep duoc).

    Neu file vuot qua MAX_DISPLAY_WIDTH, thu nho bang bo loc NEAREST (khong
    noi suy mau) de KHONG lam mo di cac vung mau dong nhat - giu nguyen gia
    tri gan dung cua cac pixel can cho thi nghiem dem "block 16-byte lap lai".
    """
    try:
        img = Image.open(io.BytesIO(file_bytes))
        img.load()  # buoc doc du lieu that su ngay, de bat loi file hong som
    except Exception as exc:
        raise UnsupportedImageError(
            f"Khong doc duoc file anh (dinh dang khong ho tro hoac file bi hong): {exc}"
        ) from exc

    img = img.convert("RGB")
    if img.width > MAX_DISPLAY_WIDTH:
        ratio = MAX_DISPLAY_WIDTH / img.width
        new_size = (MAX_DISPLAY_WIDTH, max(1, int(img.height * ratio)))
        img = img.resize(new_size, resample=Image.NEAREST)
    return img


def make_sample_image():
    """
    Tao mot anh BMP mau "thi nghiem", KHONG phai original.bmp cua giang vien
    (file do chua duoc cung cap cho phien lam viec nay). Anh co nhieu vung
    mau dong nhat lap lai dac y, de minh hoa ro "pattern leakage" cua ECB.
    """
    w, h = 280, 160
    img = Image.new("RGB", (w, h), (235, 238, 245))  # nen sang, lap lai nhieu
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, w, 36], fill=(56, 189, 248))       # thanh tieu de xanh duong
    draw.rectangle([20, 60, 120, 140], fill=(251, 146, 60))  # khoi mau cam dong nhat
    draw.ellipse([150, 55, 250, 145], fill=(220, 38, 38))    # khoi tron mau do
    draw.rectangle([160, 85, 240, 115], fill=(255, 255, 255))
    return img


def image_to_rgb_bytes(img: Image.Image):
    return img.tobytes(), img.width, img.height


def rgb_bytes_to_png_b64(raw: bytes, width: int, height: int) -> str:
    """
    Dung lai y nghia: raw co the la pixel GOC hoac pixel DA MA HOA (nhin nhu nhieu).
    Chi can du 3*width*height byte thi moi ve duoc; thieu thi cat bot kich thuoc
    hien thi cho khop (truong hop ciphertext dai hon/ngan hon do PKCS7 padding).
    """
    needed = width * height * 3
    if len(raw) < needed:
        raw = raw + bytes(needed - len(raw))  # dem bang 0 cho du de ve (chi anh huong hien thi)
    else:
        raw = raw[:needed]
    img = Image.frombytes("RGB", (width, height), raw)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def image_to_png_b64(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")
