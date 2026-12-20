import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PyQt6.QtWidgets import QApplication

from core.database import DatabaseManager
from ui.target_tab import TargetTab


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def test_add_scope_host_deduplicates_entries(tmp_path, qapp):
    db = DatabaseManager(str(tmp_path / "cloudixsai_proxy.db"))
    try:
        tab = TargetTab(db)
        tab.add_scope_host("example.com")
        tab.add_scope_host("example.com")

        assert tab.scope_table.rowCount() == 1

        rows = db.get_scope()
        assert len(rows) == 1
        assert rows[0]["host"] == "example.com"
    finally:
        db.close()
