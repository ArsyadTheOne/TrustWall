import os
import stat

import pytest

from backend.app.db import database


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions are required")
def test_init_db_restricts_database_file_permissions(tmp_path, monkeypatch):
    database_path = tmp_path / "trustwall-secure.db"
    monkeypatch.setattr(database, "DB_PATH", database_path)

    database.init_db()

    assert database_path.exists()
    assert stat.S_IMODE(database_path.stat().st_mode) == 0o600
