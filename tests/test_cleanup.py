import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from memoire.cleanup import run_cleanup  # noqa: E402
from memoire.store import MemoryStore  # noqa: E402

FAR_FUTURE = "2099-01-01T00:00:00.000Z"


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "m.db"
        self.backups = Path(self.tmp.name) / "sauvegardes"
        self.store = MemoryStore(self.db, default_project="p")
        self.addCleanup(lambda: getattr(self.store, "close", lambda: None)())
        self.store.save("fait expirable", project="p", ttl_days=1)
        self.store.save("fait durable", project="p")
        self.store.save("fait oublié", project="p")
        self.store.forget(3)

    def _count(self, sql):
        con = sqlite3.connect(str(self.db))
        try:
            return con.execute(sql).fetchone()[0]
        finally:
            con.close()

    def _age_forgotten(self):
        con = sqlite3.connect(str(self.db))
        con.execute("UPDATE entries SET updated_at = '2020-01-01T00:00:00.000Z' WHERE active = 0")
        con.commit()
        con.close()

    def test_dry_run_changes_nothing(self):
        self._age_forgotten()
        result = run_cleanup(self.store, forgotten_days=30, now=FAR_FUTURE)
        self.assertTrue(result["dry_run"])
        self.assertEqual(result["expired"], 1)
        self.assertEqual(result["forgotten"], 1)
        self.assertEqual(result["deactivated"], 0)
        self.assertEqual(self._count("SELECT COUNT(*) FROM entries"), 3)
        self.assertEqual(self._count("SELECT COUNT(*) FROM entries WHERE active = 1"), 2)
        self.assertFalse(self.backups.exists())

    def test_apply_deactivates_expired_after_backup(self):
        result = run_cleanup(self.store, forgotten_days=30, apply=True, backup_dir=self.backups,
                             now=FAR_FUTURE)
        self.assertEqual(result["deactivated"], 1)
        self.assertEqual(result["deleted"], 0)
        self.assertTrue(Path(result["backup"]).is_file())
        self.assertEqual(self._count("SELECT COUNT(*) FROM entries"), 3)
        self.assertEqual(self._count("SELECT COUNT(*) FROM entries WHERE active = 1"), 1)

    def test_hard_deletes_only_old_forgotten_entries(self):
        self._age_forgotten()
        result = run_cleanup(self.store, forgotten_days=30, apply=True, hard=True,
                             backup_dir=self.backups)
        self.assertEqual(result["deleted"], 1)
        self.assertEqual(self._count("SELECT COUNT(*) FROM entries"), 2)
        self.assertEqual(self._count("SELECT COUNT(*) FROM entries WHERE active = 1"), 2)

    def test_recent_forgotten_entries_are_kept(self):
        result = run_cleanup(self.store, forgotten_days=30, apply=True, hard=True,
                             backup_dir=self.backups)
        self.assertEqual(result["deleted"], 0)
        self.assertEqual(self._count("SELECT COUNT(*) FROM entries"), 3)

    def test_hard_requires_apply_and_backup(self):
        with self.assertRaises(ValueError):
            run_cleanup(self.store, forgotten_days=30, hard=True, backup_dir=self.backups)
        with self.assertRaises(ValueError):
            run_cleanup(self.store, forgotten_days=30, apply=True)

    def test_days_are_bounded(self):
        for bad in [0, -5, 3651, "30", 1.5]:
            with self.subTest(days=bad), self.assertRaises(ValueError):
                run_cleanup(self.store, forgotten_days=bad)


if __name__ == "__main__":
    unittest.main()
