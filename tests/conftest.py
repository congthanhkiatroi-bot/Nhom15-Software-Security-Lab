"""
conftest.py
-----------
Cho phep pytest tim thay cac module o thu muc goc du an (app.py, config.py,
modules/...) khi chay `pytest` tu thu muc goc.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Flask test client, dung MOT file SQLite rieng trong thu muc tam cho moi test
    (khong dung chung voi data/experiments.sqlite3 that, de cac test khong anh huong
    lan nhau hoac anh huong du lieu that cua ban khi chay thu nghiem)."""
    import config
    monkeypatch.setattr(config, "DATABASE_PATH", str(tmp_path / "test.sqlite3"))

    import app as app_module
    flask_app = app_module.create_app()
    flask_app.config.update(TESTING=True)
    with flask_app.test_client() as c:
        yield c
