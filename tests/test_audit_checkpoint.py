"""Ancrage détaché du journal : uniquement des bases temporaires."""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from memoire.store import MemoryStore

try:
    import sqlcipher3.dbapi2  # noqa: F401
except ImportError:
    HAS_SQLCIPHER = False
else:
    HAS_SQLCIPHER = True


class AuditCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "test.db"
        self.store = MemoryStore(self.db, default_project="test")

    def sql(self, sql, args=()):
        with closing(sqlite3.connect(self.db)) as con, con:
            con.execute(sql, args)

    def seed(self):
        for i in range(3):
            self.store.save(f"Contenu privé distinct numéro {i}")
        return self.store.audit_checkpoint()

    def test_canonical_json_and_readonly(self):
        anchor = self.seed()
        with closing(sqlite3.connect(self.db)) as con:
            rows = con.execute("SELECT id,timestamp,action,result,entry_id,scope "
                               "FROM audit_events ORDER BY id").fetchall()
        canonical = b"".join((json.dumps(row, ensure_ascii=True, separators=(",", ":"))
                               + "\n").encode("ascii") for row in rows)
        self.assertEqual(anchor, {"version": 1, "count": 3, "max_id": 3,
                                  "sha256": hashlib.sha256(canonical).hexdigest()})
        self.assertNotIn("Contenu privé", json.dumps(anchor))
        readonly = MemoryStore(self.db, read_only=True)
        with mock.patch.object(readonly, "_connect", wraps=readonly._connect) as connect:
            self.assertEqual(readonly.audit_checkpoint(), anchor)
            self.assertTrue(readonly.audit_verify_checkpoint(anchor))
            self.assertTrue(all(call.kwargs == {"readonly": True} for call in connect.call_args_list))

    def test_empty_and_later_appends(self):
        empty = self.store.audit_checkpoint()
        self.assertTrue(self.store.audit_verify_checkpoint(empty))
        anchor = self.seed()
        self.store.save("Ajout légitime après ancrage")
        self.assertTrue(self.store.audit_verify_checkpoint(anchor))
        self.assertTrue(self.store.audit_verify_checkpoint(empty))
        self.sql("DELETE FROM audit_events WHERE id > ?", (anchor["max_id"],))
        self.assertTrue(self.store.audit_verify_checkpoint(anchor))
        self.sql("INSERT INTO audit_events VALUES(0,'t','a','r',NULL,NULL)")
        self.assertTrue(self.store.audit_verify_checkpoint(empty))

    def test_tampering(self):
        operations = [
            "UPDATE audit_events SET result='falsifié' WHERE id=2",
            "DELETE FROM audit_events WHERE id=2",
            "UPDATE audit_events SET action='forgé', result='created' WHERE id=2",
            "DELETE FROM audit_events WHERE id>=2",
            "UPDATE audit_events SET id=10 WHERE id=2",
            "UPDATE audit_events SET scope=x'00' WHERE id=2",
            "INSERT INTO audit_events VALUES(0,'t','a','r',NULL,NULL)",
        ]
        for operation in operations:
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "db"
                store = MemoryStore(db, default_project="test")
                for i in range(3):
                    store.save(f"Événement {i}")
                anchor = store.audit_checkpoint()
                with closing(sqlite3.connect(db)) as con, con:
                    con.execute(operation)
                self.assertFalse(store.audit_verify_checkpoint(anchor))

    def test_insert_into_gap_and_replacement(self):
        self.seed()
        self.sql("DELETE FROM audit_events WHERE id=2")
        anchor = self.store.audit_checkpoint()
        self.sql("INSERT INTO audit_events VALUES(2,'faux','save','created',1,'project')")
        self.assertFalse(self.store.audit_verify_checkpoint(anchor))
        self.sql("DELETE FROM audit_events WHERE id=2")
        self.sql("DELETE FROM audit_events WHERE id=1")
        self.sql("INSERT INTO audit_events VALUES(1,'faux','save','created',1,'project')")
        self.assertFalse(self.store.audit_verify_checkpoint(anchor))

    def test_snapshot_stays_consistent_during_concurrent_write(self):
        anchor = self.seed()
        original = json.JSONEncoder.iterencode
        changed = False

        def mutate(encoder, value, *args, **kwargs):
            nonlocal changed
            if not changed:
                changed = True
                self.sql("UPDATE audit_events SET result='modifié' WHERE id=3")
            return original(encoder, value, *args, **kwargs)

        with mock.patch.object(json.JSONEncoder, "iterencode", mutate):
            self.assertEqual(self.store.audit_checkpoint(), anchor)
        self.assertFalse(self.store.audit_verify_checkpoint(anchor))

    def test_invalid_checkpoints(self):
        valid = self.store.audit_checkpoint()
        invalid = [None, [], "{}", {}, {**valid, "extra": 1},
                   {**valid, "version": True}, {**valid, "version": 2},
                   {**valid, "count": True}, {**valid, "count": -1},
                   {**valid, "count": 1}, {**valid, "max_id": 1},
                   {**valid, "max_id": 2**63}, {**valid, "sha256": "A" * 64},
                   {**valid, "sha256": "0" * 63}, {**valid, "sha256": 1}]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.store.audit_verify_checkpoint(value)
        forged = {**valid, "sha256": "0" * 64}
        self.assertFalse(self.store.audit_verify_checkpoint(forged))

    def test_missing_table_or_marker_is_error_without_migration(self):
        for sql in ("DROP TABLE audit_events", "DROP TABLE meta",
                    "DELETE FROM meta WHERE key='audit_enabled'",
                    "UPDATE meta SET value='0' WHERE key='audit_enabled'"):
            with self.subTest(sql=sql), tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "db"
                store = MemoryStore(db)
                anchor = store.audit_checkpoint()
                with closing(sqlite3.connect(db)) as con, con:
                    con.execute(sql)
                with self.assertRaises(RuntimeError):
                    store.audit_checkpoint()
                with self.assertRaises(RuntimeError):
                    store.audit_verify_checkpoint(anchor)

    @unittest.skipUnless(HAS_SQLCIPHER, "sqlcipher3 facultatif indisponible")
    def test_sqlcipher(self):
        db = Path(self.tmp.name) / "encrypted.db"
        key = bytes(range(32))
        store = MemoryStore(db, default_project="test", encryption_key=key)
        store.save("Entrée chiffrée")
        anchor = store.audit_checkpoint()
        reader = MemoryStore(db, encryption_key=key, read_only=True)
        self.assertTrue(reader.audit_verify_checkpoint(anchor))
        store.save("Ajout chiffré")
        self.assertTrue(reader.audit_verify_checkpoint(anchor))
        with store._tx() as con:
            con.execute("DELETE FROM audit_events WHERE id=1")
        self.assertFalse(reader.audit_verify_checkpoint(anchor))


if __name__ == "__main__":
    unittest.main()
