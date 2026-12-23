"""
test_john_runner.py
---------------------
Kiem tra tich hop voi John the Ripper THAT. Neu may chay test khong co
'john' cai san, test tu SKIP (khong bao loi gia), dung yeu cau cua de tai:
"Neu khong the chay kiem thu thuc te, phai noi ro".
"""
import os
import stat

import pytest

from modules import john_runner as jr

_HAS_JOHN = jr.find_john_binary() is not None
_HAS_WORDLIST = jr.wordlist_available()


@pytest.mark.skipif(not _HAS_JOHN, reason="John the Ripper (john) khong co tren may nay")
@pytest.mark.skipif(not _HAS_WORDLIST, reason="Khong tim thay tu dien /usr/share/john/password.lst")
def test_dictionary_password_is_cracked_and_strong_one_is_not():
    groups = {
        "dict_word": "password",       # co trong tu dien -> phai pha duoc
        "strong_random": "zQ9!kR2vTmXpL8",  # khong co trong tu dien -> KHONG duoc pha duoc
    }
    result = jr.run_experiment(groups)
    assert result["available"] is True
    assert result["status"] == "ok"
    assert result["returncode"] == 0
    assert "dict_word" in result["cracked"]
    assert result["cracked"]["dict_word"]["password"] == "password"
    assert "strong_random" in result["not_cracked"]
    assert "strong_random" not in result["cracked"]


@pytest.mark.skipif(not _HAS_JOHN, reason="John the Ripper (john) khong co tren may nay")
@pytest.mark.skipif(not _HAS_WORDLIST, reason="Khong tim thay tu dien /usr/share/john/password.lst")
def test_individual_crack_times_differ_from_total_elapsed_and_from_each_other():
    """
    Day la test truc tiep cho yeu cau: "khong duoc dung tong thoi gian de
    bieu dien nhu thoi gian rieng cua tung mat khau". Dung it nhat 2 mat khau
    chac chan co trong tu dien (de ca 2 deu duoc pha, co 2 gia tri thoi gian
    rieng that su de so sanh), va kiem tra:
    1) ca hai co individual_time_available=True (thoi gian rieng do duoc that),
    2) thoi gian rieng cua TUNG mat khau <= tong thoi gian ca tien trinh
       (khong the lon hon, vi no la 1 moc thoi gian TRONG qua trinh chay),
    3) tong thoi gian KHONG duoc dung lam gia tri rieng cho ca hai mat khau -
       cu the, it nhat MOT trong hai phai khac voi elapsed_seconds (vi that
       ra ca hai deu khac, nhung chi can chung minh khong phai ca 2 deu BI
       GAN BANG elapsed_seconds, tuc la co that su do rieng chu khong phai
       copy tong vao).
    """
    groups = {"a": "123456", "b": "password"}
    result = jr.run_experiment(groups)
    assert result["status"] == "ok"
    assert set(result["cracked"].keys()) == {"a", "b"}

    for g in ("a", "b"):
        assert result["cracked"][g]["individual_time_available"] is True
        t = result["cracked"][g]["time_seconds"]
        assert t is not None
        assert 0 <= t <= result["elapsed_seconds"]

    # Khong duoc "gia mao" bang cach gan ca hai thoi gian rieng = tong thoi gian.
    times = {result["cracked"]["a"]["time_seconds"], result["cracked"]["b"]["time_seconds"]}
    assert not (len(times) == 1 and result["elapsed_seconds"] in times)


def test_tool_error_status_distinguishes_from_not_cracked(tmp_path):
    """
    Gia lap mot binary 'john' bi loi THAT SU (return code != 0, co stderr) -
    phai duoc phan loai status='tool_error', KHAC voi truong hop binh thuong
    "khong tim thay mat khau" (status='ok', chi la cracked rong).
    """
    fake_bin = tmp_path / "fake_john_err.sh"
    fake_bin.write_text("#!/bin/bash\necho 'simulated real tool failure' >&2\nexit 5\n")
    fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IEXEC)

    import config
    old_path = config.JOHN_PATH
    config.JOHN_PATH = str(fake_bin)
    try:
        result = jr.run_experiment({"a": "123456"})
    finally:
        config.JOHN_PATH = old_path

    assert result["available"] is True
    assert result["status"] == "tool_error"
    assert result["returncode"] == 5
    assert "simulated real tool failure" in result["stderr_excerpt"]


def test_timeout_status_and_does_not_hang_forever(tmp_path):
    """
    Gia lap mot binary 'john' bi treo (khong bao gio tu thoat) - phai duoc
    kill va bao cao status='timeout' trong mot khoang thoi gian CO GIOI HAN
    (khong duoc treo vo han), ke ca khi tien trinh gia lap tu spawn ra mot
    tien trinh con van giu pipe stdout/stderr mo sau khi tien trinh cha bi
    kill (day la loi thuc su da tung gap va sua trong qua trinh phat trien).
    """
    import time as _time

    fake_bin = tmp_path / "fake_john_hang.sh"
    fake_bin.write_text("#!/bin/bash\nsleep 30\n")
    fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IEXEC)

    import config
    old_path = config.JOHN_PATH
    old_timeout = config.JOHN_TIMEOUT_SECONDS
    config.JOHN_PATH = str(fake_bin)
    config.JOHN_TIMEOUT_SECONDS = 1
    try:
        t0 = _time.time()
        result = jr.run_experiment({"a": "123456"})
        wall = _time.time() - t0
    finally:
        config.JOHN_PATH = old_path
        config.JOHN_TIMEOUT_SECONDS = old_timeout

    assert result["status"] == "timeout"
    # Phai bi gioi han ro rang (khong treo vo han cho den khi fake script tu
    # thoat sau 30s) - cho phep vai giay du de kill/cleanup, nhung phai it
    # hon nhieu so voi thoi gian "sleep 30" cua script gia.
    assert wall < 10, f"run_experiment khong duoc treo qua lau khi timeout (mat {wall:.1f}s)"
