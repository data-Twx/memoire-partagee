import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from memoire.dashboard import DashboardApp, dispatch  # noqa: E402
from memoire.store import MemoryStore  # noqa: E402


class DashboardCleanupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "memo.db"
        self.backups = Path(self.tmp.name) / "sauvegardes"
        store = MemoryStore(str(self.db), default_project="alpha")
        store.save("fait à garder", project="alpha")
        store.save("fait oublié", project="alpha")
        store.forget(2)
        con = sqlite3.connect(str(self.db))
        con.execute("UPDATE entries SET updated_at = '2020-01-01T00:00:00Z' WHERE active = 0")
        con.commit()
        con.close()
        self.app = DashboardApp(self.db, Path(self.tmp.name) / "access.db")
        patcher = mock.patch("memoire.cleanup.DEFAULT_BACKUP_DIR", self.backups)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _count(self):
        con = sqlite3.connect(str(self.db))
        try:
            return con.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
        finally:
            con.close()

    def test_dry_run_is_default_and_changes_nothing(self):
        status, data = dispatch(self.app, "POST", "/api/cleanup", {}, {"forgotten_days": 30})
        self.assertEqual(status, 200)
        self.assertTrue(data["dry_run"])
        self.assertEqual(self._count(), 2)
        self.assertFalse(self.backups.exists())

    def test_hard_requires_apply_and_confirmation(self):
        for body in [{"forgotten_days": 30, "hard": True},
                     {"forgotten_days": 30, "hard": True, "apply": True},
                     {"forgotten_days": 30, "hard": True, "confirm_hard": True}]:
            with self.subTest(body=body):
                status, data = dispatch(self.app, "POST", "/api/cleanup", {}, body)
                self.assertEqual(status, 400 if "error" in data else 200)
                self.assertEqual(self._count(), 2)

    def test_apply_with_confirmation_deletes_after_backup(self):
        status, data = dispatch(self.app, "POST", "/api/cleanup", {},
                                {"forgotten_days": 30, "apply": True, "hard": True, "confirm_hard": True})
        self.assertEqual(status, 200)
        self.assertEqual(data["deleted"], 1)
        self.assertTrue(Path(data["backup"]).is_file())
        self.assertEqual(self._count(), 1)

    def test_rejects_invalid_flags_and_days(self):
        status, data = dispatch(self.app, "POST", "/api/cleanup", {},
                                {"forgotten_days": 30, "apply": "oui"})
        self.assertEqual(status, 400)
        status, data = dispatch(self.app, "POST", "/api/cleanup", {}, {"forgotten_days": 0})
        self.assertEqual(status, 400)

    def test_audit_lists_events_without_content(self):
        dispatch(self.app, "POST", "/api/cleanup", {},
                 {"forgotten_days": 30, "apply": True, "hard": True, "confirm_hard": True})
        status, events = dispatch(self.app, "GET", "/api/audit", {"limit": ["50"]})
        self.assertEqual(status, 200)
        actions = {e["action"] for e in events}
        self.assertIn("cleanup", actions)
        self.assertNotIn("fait oublié", str(events))
        status, data = dispatch(self.app, "GET", "/api/audit", {"limit": ["0"]})
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
