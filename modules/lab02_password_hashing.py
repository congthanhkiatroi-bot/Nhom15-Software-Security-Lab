"""
lab02_password_hashing.py
-------------------------
Lab 02 - Password Hashing, Salt and Argon2id.

Minh hoa 3 y chinh, toan bo bang phep tinh THAT (khong hardcode so lieu):
1) Cung mot mat khau, bam SHA-256 nhieu lan -> luon ra CUNG mot hash (khong salt).
2) Cung mot mat khau, salt khac nhau -> hash khac nhau (du la SHA-256 tho hay
   Argon2id, vi Argon2id tu sinh salt ngau nhien moi lan goi hash()).
3) So sanh thoi gian: SHA-256 rat nhanh (hang trieu lan/giay co the dat duoc
   bang GPU) trong khi Argon2id duoc thiet ke CHAM va TON BO NHO co chu dich,
   voi 3 muc cau hinh (nhe/vua/nang) do thoi gian thuc te tren may dang chay.
"""
from flask import Blueprint, render_template, request

from modules import db, hashing_utils as hu

bp = Blueprint("lab02", __name__, template_folder="../templates")

LAB = "lab02"
TITLE = "Password Hashing, Salt & Argon2id"

ARGON2_PRESETS = {
    "light (demo)": dict(time_cost=1, memory_cost=8 * 1024, parallelism=2),
    "default": dict(time_cost=3, memory_cost=65536, parallelism=4),
    "heavy (illustrative only)": dict(time_cost=5, memory_cost=131072, parallelism=4),
}

# So lan lap SHA-256 dung cho benchmark toc do (khong phai so lan dung thuc
# te khi luu mat khau - that ra KHONG NEN lap SHA-256 nhieu lan de luu mat
# khau, day chi la cach de "dua ve cung thang do" voi 1 lan goi Argon2id,
# vi 1 lan goi SHA-256 don le qua nhanh (micro-giay) de so sanh co y nghia.
SHA256_BENCHMARK_ITERATIONS = 200_000
# So lan goi Argon2id cho MOI preset trong benchmark (chi 1 lan, vi muc dich
# la do thoi gian CUA MOT LAN BAM THAT SU khi dang ky/dang nhap - khac voi
# SHA-256 o tren, noi can lap nhieu lan moi do duoc).
ARGON2_BENCHMARK_CALLS_PER_PRESET = 1


@bp.route("/", methods=["GET", "POST"])
def index():
    result = None
    password = "green"
    verify_password = ""
    if request.method == "POST":
        password = request.form.get("password", "green").strip() or "green"
        verify_password = request.form.get("verify_password", "").strip()

        # 1) SHA-256 khong salt - cung mat khau phai ra cung 1 hash moi lan
        plain1 = hu.sha256_plain(password)
        plain2 = hu.sha256_plain(password)

        # 2) SHA-256 + salt ngau nhien khac nhau cho "hai nguoi dung"
        import os
        salt_a, salt_b = os.urandom(8), os.urandom(8)
        salted_a = hu.sha256_salted(password, salt_a)
        salted_b = hu.sha256_salted(password, salt_b)

        # 3) Argon2id - 2 lan goi hash() cho CUNG mat khau se sinh 2 chuoi khac nhau
        #    (vi ben trong tu dong sinh salt ngau nhien), kem thoi gian that
        argon_runs = {}
        for name, params in ARGON2_PRESETS.items():
            h, t = hu.make_argon2_hash(password, **params)
            argon_runs[name] = {
                "hash": h,
                "calls": ARGON2_BENCHMARK_CALLS_PER_PRESET,
                "time_seconds": round(t, 4),
                "time_per_hash_seconds": round(t / ARGON2_BENCHMARK_CALLS_PER_PRESET, 4),
                "params": params,
            }

        argon_hash_1, _ = hu.make_argon2_hash(password, **ARGON2_PRESETS["default"])
        argon_hash_2, _ = hu.make_argon2_hash(password, **ARGON2_PRESETS["default"])

        sha_time = hu.time_sha256(password, iterations=SHA256_BENCHMARK_ITERATIONS)
        sha_time_per_hash = sha_time / SHA256_BENCHMARK_ITERATIONS

        verify_result = None
        if verify_password:
            verify_result = {
                "against_default_argon2": hu.verify_argon2_hash(verify_password, argon_hash_1),
            }

        result = {
            "plain_sha256": plain1,
            "plain_sha256_repeat_matches": plain1 == plain2,
            "salt_a_hex": salt_a.hex(),
            "salt_b_hex": salt_b.hex(),
            "salted_a": salted_a,
            "salted_b": salted_b,
            "salted_differ": salted_a != salted_b,
            "argon_hash_1": argon_hash_1,
            "argon_hash_2": argon_hash_2,
            "argon_hashes_differ": argon_hash_1 != argon_hash_2,
            "argon_runs": argon_runs,
            "sha256_iterations": SHA256_BENCHMARK_ITERATIONS,
            "sha256_time_total_seconds": round(sha_time, 4),
            "sha256_time_per_hash_seconds": round(sha_time_per_hash, 9),
            "verify_result": verify_result,
        }

        db.save_experiment(
            lab=LAB, title=TITLE,
            inputs={"password": password, "verify_password": verify_password},
            outputs={
                "plain_sha256_repeat_matches": result["plain_sha256_repeat_matches"],
                "salted_differ": result["salted_differ"],
                "argon_hashes_differ": result["argon_hashes_differ"],
                "sha256_iterations": SHA256_BENCHMARK_ITERATIONS,
                "sha256_time_total_seconds": result["sha256_time_total_seconds"],
                "sha256_time_per_hash_seconds": result["sha256_time_per_hash_seconds"],
                "argon_times_per_hash": {k: v["time_per_hash_seconds"] for k, v in argon_runs.items()},
            },
        )

    return render_template("lab02.html", active="lab02", password=password,
                            verify_password=verify_password, result=result)
