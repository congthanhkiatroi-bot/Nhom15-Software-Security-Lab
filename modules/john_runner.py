"""
john_runner.py
--------------
Goi cong cu John the Ripper THAT (khong gia lap) de do mat khau yeu trong Lab 01.

QUAN TRONG - gioi han pham vi theo dung yeu cau de tai:
- KHONG dung toi /etc/passwd hay /etc/shadow that cua may dang chay app.
- Chi tao file hash CUA RIENG Lab (trong thu muc data/lab01_sessions/), voi
  nguoi dung va mat khau GIA LAP do chinh nguoi dung nhap tren giao dien.
- Gioi han thoi gian chay (JOHN_TIMEOUT_SECONDS) de trang khong bi treo khi
  mat khau khong nam trong tu dien - trong truong hop do, ket qua la "chua
  pha duoc trong thoi gian gioi han", KHONG duoc bia ra la da pha duoc.

VE THOI GIAN HIEN THI (quan trong - tranh nham lan):
  "elapsed_seconds" la TONG thoi gian ca tien trinh john chay (toan bo 4 nhom
  mat khau cung luc, vi john xu ly ca file hash trong 1 lan goi). Day KHONG
  PHAI la thoi gian rieng de pha 1 mat khau cu the.
  De co thoi gian rieng cho TUNG mat khau, ham nay DOC TRUC TIEP output cua
  john theo tung dong, ngay khi no xuat hien (thay vi doi ca tien trinh ket
  thuc roi chay --show), va ghi lai thoi diem (tinh tu luc bat dau) ma dong
  "mat_khau (ten_nhom)" xuat hien tren stdout. Day la thoi gian THAT - tinh
  tu luc bat dau tien trinh den luc john bao da tim ra mat khau do - nhung
  van chi la UOC LUONG o muc do dong (line-buffered), khong phai do chinh
  xac tung micro-giay ben trong john.
  Neu vi ly do nao do khong bat duoc dong rieng cho 1 mat khau (vi du john
  in dong do qua nhanh ngay khi vua khoi dong, truoc khi vong lap doc kip
  bat dau), ket qua se co individual_time_available=False cho mat khau do,
  va KHONG duoc gan "elapsed_seconds" (tong) vao do - ham chi de time_seconds=None,
  giao dien phai hien thi ro la "khong do duoc thoi gian rieng", chu khong
  duoc dung tam thoi gian tong de thay the.
"""
import os
import re
import select
import shutil
import subprocess
import time
import uuid

import config
from modules.hashing_utils import make_shadow_hash

SESSIONS_DIR = os.path.join(config.DATA_DIR, "lab01_sessions")
os.makedirs(SESSIONS_DIR, exist_ok=True)

WORDLIST_PATH = "/usr/share/john/password.lst"

# Dong ket qua cua john trong qua trinh chay (khong phai --show) co dang:
#   "<mat_khau>       (<ten_nhom>)"
_CRACK_LINE_RE = re.compile(r"^(?P<pwd>\S+)\s+\((?P<grp>\S+)\)\s*$")

STDERR_EXCERPT_MAX_CHARS = 2000


def find_john_binary():
    """Tim file thuc thi john: uu tien JOHN_PATH trong .env, sau do tim trong PATH."""
    if config.JOHN_PATH and os.path.isfile(config.JOHN_PATH):
        return config.JOHN_PATH
    found = shutil.which("john")
    if found:
        return found
    # Vi tri cai dat pho bien tren Ubuntu/Debian khi apt khong them vao PATH cua user
    for candidate in ("/usr/sbin/john", "/usr/bin/john"):
        if os.path.isfile(candidate):
            return candidate
    return None


def wordlist_available():
    return os.path.isfile(WORDLIST_PATH)


def run_experiment(password_groups: dict):
    """
    password_groups: dict { ten_nhom: mat_khau }, vi du
        {"rat_yeu": "123456", "tu_dien": "password", "trung_binh": "Password123", ...}

    Tra ve dict mo ta ket qua THAT (khong hardcode):
    {
        "available": bool,          # co John + wordlist tren may khong
        "reason": str | None,       # mo ta ngan cho nguoi dung (vd da het gio)
        "status": "ok" | "timeout" | "tool_error",
        "returncode": int | None,   # ma thoat cua tien trinh john chinh (None neu bi kill vi timeout)
        "stderr_excerpt": str,      # noi dung stderr that (cat bot neu qua dai), rong neu khong co
        "cracked": {ten_nhom: {"password": str, "time_seconds": float | None,
                                 "individual_time_available": bool}},
        "not_cracked": [ten_nhom, ...],
        "elapsed_seconds": float,   # TONG thoi gian ca tien trinh - KHONG phai thoi gian rieng tung mat khau
        "hash_file": str,
        "command": str,
        "wordlist_size": int,
    }
    """
    john_bin = find_john_binary()
    if not john_bin:
        return {
            "available": False,
            "reason": (
                "Khong tim thay chuong trinh 'john' (John the Ripper) tren he thong. "
                "Hay cai dat bang: sudo apt-get install john (Ubuntu/Debian/WSL), "
                "roi chay lai thi nghiem."
            ),
            "status": "tool_error",
        }
    if not wordlist_available():
        return {
            "available": False,
            "reason": f"Khong tim thay tu dien mat khau tai {WORDLIST_PATH}.",
            "status": "tool_error",
        }

    session_id = uuid.uuid4().hex[:10]
    hash_file = os.path.join(SESSIONS_DIR, f"session_{session_id}.txt")
    # Ban john 1.9.0 (khong phai jumbo) khong co co "--pot=", no luon ghi vao
    # ~/.john/john.pot. De moi phien thi nghiem DOC LAP voi nhau (khong bi anh
    # huong boi ket qua cua lan chay truoc), ta tao mot thu muc HOME rieng cho
    # tung session va truyen vao qua bien moi truong HOME khi goi subprocess.
    session_home = os.path.join(SESSIONS_DIR, f"home_{session_id}")
    os.makedirs(session_home, exist_ok=True)
    env = dict(os.environ)
    env["HOME"] = session_home

    # 1) Tao file hash GIA LAP (giong dinh dang /etc/shadow that nhung la cua rieng Lab)
    lines = []
    for group_name, password in password_groups.items():
        h = make_shadow_hash(password)  # rounds=5000, giong vi du trong tai lieu
        lines.append(f"{group_name}:{h}")
    with open(hash_file, "w") as f:
        f.write("\n".join(lines) + "\n")

    # 2) Chay John that, chi dung che do tu dien (wordlist), co gioi han thoi gian.
    #    Khong dung --incremental (brute force) vi co the chay rat lau.
    cmd = [
        john_bin,
        f"--wordlist={WORDLIST_PATH}",
        "--format=crypt",
        hash_file,
    ]

    cracked_at = {}  # ten_nhom -> {"password":..., "time_seconds": float}  (doc duoc tu stdout khi dang chay)
    stdout_tail = []
    timed_out = False
    returncode = None
    stderr_text = ""

    start = time.perf_counter()
    deadline = start + config.JOHN_TIMEOUT_SECONDS
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([proc.stdout], [], [], min(remaining, 0.5))
            if ready:
                line = proc.stdout.readline()
                if line == "":
                    if proc.poll() is not None:
                        break
                    continue
                now = time.perf_counter()
                stripped = line.strip()
                stdout_tail.append(stripped)
                m = _CRACK_LINE_RE.match(stripped)
                if m and m.group("grp") in password_groups and m.group("grp") not in cracked_at:
                    cracked_at[m.group("grp")] = {
                        "password": m.group("pwd"),
                        "time_seconds": round(now - start, 3),
                        "individual_time_available": True,
                    }
            else:
                if proc.poll() is not None:
                    break

        if timed_out:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        else:
            # Tien trinh da tu ket thuc - doc not het stdout/stderr con lai (vd dong
            # tong ket "Session completed") va lay ma thoat that. Bounded bang
            # timeout=5: neu mot tien trinh chau (hiem, nhung phong ngua) van
            # giu pipe mo sau khi tien trinh chinh ket thuc, .communicate() se
            # nem TimeoutExpired thay vi treo vo han - bat loi nay thay vi de
            # no lam sap ca request.
            try:
                remaining_out, remaining_err = proc.communicate(timeout=5)
                if remaining_err:
                    stderr_text += remaining_err
                if remaining_out:
                    for extra_line in remaining_out.splitlines():
                        extra_line = extra_line.strip()
                        stdout_tail.append(extra_line)
                        m = _CRACK_LINE_RE.match(extra_line)
                        if m and m.group("grp") in password_groups and m.group("grp") not in cracked_at:
                            cracked_at[m.group("grp")] = {
                                "password": m.group("pwd"),
                                "time_seconds": round(time.perf_counter() - start, 3),
                                "individual_time_available": True,
                            }
            except subprocess.TimeoutExpired:
                pass
        returncode = proc.returncode
    finally:
        # Lay THEM stderr con lai NEU co san ngay (khong duoc goi .read() chan
        # vo han: neu tien trinh con (vd john, hoac mot script gia lap trong
        # test) da tu spawn ra tien trinh chau va tien trinh chau do van giu
        # dau ghi (write end) cua pipe stderr sau khi tien trinh cha bi kill,
        # .read() se khong bao gio thay EOF va treo vinh vien. Dung select
        # voi thoi gian gioi han ngan de doc "best effort", khong doi EOF that su.
        try:
            if proc.stderr and not proc.stderr.closed:
                ready, _, _ = select.select([proc.stderr], [], [], 1.0)
                if ready:
                    leftover_err = os.read(proc.stderr.fileno(), 65536).decode("utf-8", errors="replace")
                    if leftover_err:
                        stderr_text += leftover_err
        except Exception:
            pass

    elapsed = time.perf_counter() - start

    # 3) Doi chieu voi --show de co danh sach da pha duoc DANG TIN CAY HON (doc
    #    tu file .pot thay vi chi dua vao da parse stdout o tren). Neu mot nhom
    #    duoc --show xac nhan la da pha nhung KHONG co trong cracked_at (vi du
    #    dong xuat hien qua nhanh ngay khi vua khoi dong, truoc khi vong lap kip
    #    doc), van ghi nhan la da pha NHUNG thoi gian rieng = None (khong duoc
    #    gan tam thoi gian tong "elapsed" vao do).
    #    Buoc nay la MOT LAN GOI SUBPROCESS KHAC, co the tu no bi treo/loi doc
    #    lap voi lan chay chinh o tren - vi vay phai bat loi rieng, KHONG de no
    #    lam sap ca request neu lan chay chinh da thanh cong.
    #    Neu lan chay chinh DA timeout, bo qua buoc nay (cung mot binary dang
    #    co van de, goi them se chi cong them do tre khong can thiet) - tin
    #    tuong hoan toan vao ket qua da doc duoc tu stdout trong qua trinh chay.
    show_check_failed_reason = None
    if timed_out:
        show_check_failed_reason = (
            "Da bo qua buoc doi chieu 'john --show' vi lan chay chinh da qua thoi gian gioi han - "
            "ket qua duoi day chi dua tren output doc truc tiep trong qua trinh chay."
        )
    else:
        try:
            show = subprocess.run(
                [john_bin, "--show", "--format=crypt", hash_file],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                env=env,
            )
            for line in show.stdout.splitlines():
                if ":" in line and not line.startswith(("0 password", "password hashes cracked")):
                    group_name, _, pwd = line.partition(":")
                    if group_name in password_groups and group_name not in cracked_at:
                        cracked_at[group_name] = {
                            "password": pwd,
                            "time_seconds": None,
                            "individual_time_available": False,
                        }
        except subprocess.TimeoutExpired:
            show_check_failed_reason = (
                "Buoc doi chieu 'john --show' bi qua thoi gian - ket qua duoi day chi dua tren "
                "output doc truc tiep trong qua trinh chay (co the thieu mot vai mat khau da pha "
                "ma stdout khong kip bat duoc)."
            )
        except Exception as exc:  # loi bat ngo khac (vd quyen truy cap) - khong de sap request
            show_check_failed_reason = f"Buoc doi chieu 'john --show' bi loi: {exc}"

    not_cracked = [g for g in password_groups if g not in cracked_at]

    # 4) Phan loai trang thai chay THAT cua john (khong gia dinh):
    #    - "timeout": vuot qua JOHN_TIMEOUT_SECONDS, tien trinh bi kill thu cong.
    #    - "tool_error": tien trinh tu ket thuc nhung ma thoat != 0 (loi cong cu
    #      thuc su - vi du sai tham so, khong doc duoc file - KHONG phai "khong
    #      tim thay mat khau", vi khong tim thay mat khau van tra ve ma thoat 0).
    #    - "ok": tien trinh chay va ket thuc binh thuong (ma thoat 0), du co
    #      pha duoc mat khau nao hay khong.
    if timed_out:
        status = "timeout"
        reason = (
            f"Da dat gioi han thoi gian {config.JOHN_TIMEOUT_SECONDS}s. Tien trinh john da bi "
            "dung (kill) de trang khong bi treo. Cac mat khau chua xuat hien trong ket qua duoc "
            "xem la CHUA pha duoc trong gioi han nay - KHONG co nghia la khong the pha duoc."
        )
    elif returncode not in (0, None):
        status = "tool_error"
        reason = (
            f"john ket thuc voi ma loi (return code = {returncode}), nghia la co loi THUC SU khi "
            "chay cong cu (khac voi truong hop 'khong tim thay mat khau', vi truong hop do john van "
            "tra ve ma thoat 0). Xem stderr_excerpt de biet chi tiet."
        )
    else:
        status = "ok"
        reason = None

    if show_check_failed_reason:
        reason = (reason + " " if reason else "") + show_check_failed_reason

    stderr_excerpt = (stderr_text or "").strip()
    if len(stderr_excerpt) > STDERR_EXCERPT_MAX_CHARS:
        stderr_excerpt = stderr_excerpt[:STDERR_EXCERPT_MAX_CHARS] + " …(cat bot)"

    return {
        "available": True,
        "status": status,
        "reason": reason,
        "returncode": returncode,
        "stderr_excerpt": stderr_excerpt,
        "cracked": cracked_at,
        "not_cracked": not_cracked,
        "elapsed_seconds": round(elapsed, 3),
        "hash_file": os.path.relpath(hash_file, config.BASE_DIR),
        "command": " ".join(cmd),
        "wordlist_size": sum(1 for _ in open(WORDLIST_PATH, encoding="latin-1")),
    }
