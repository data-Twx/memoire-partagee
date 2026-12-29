import builtins
import asyncio
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

from memoire.store import MemoryStore

try:
    import sqlcipher3.dbapi2  # noqa: F401
except ImportError:
    HAS_SQLCIPHER = False
else:
    HAS_SQLCIPHER = True


class EncryptionValidationTests(unittest.TestCase):
    def test_encrypted_mode_requires_explicit_database(self):
        with self.assertRaisesRegex(ValueError, "explicite"):
            MemoryStore(encryption_key=b"x" * 32)
    def test_invalid_key_does_not_create_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "memory.db"
            for key in (b"", b"x" * 31, b"x" * 33, "x" * 32, bytearray(32)):
                with self.subTest(key_type=type(key), length=len(key)):
                    with self.assertRaises(ValueError):
                        MemoryStore(path, encryption_key=key)
                    self.assertFalse(path.exists())

    def test_missing_driver_does_not_fallback_or_create_database(self):
        original_import = builtins.__import__

        def guarded_import(name, *args, **kwargs):
            if name == "sqlcipher3.dbapi2":
                raise ImportError("private diagnostic")
            return original_import(name, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "memory.db"
            with mock.patch("builtins.__import__", side_effect=guarded_import):
                with self.assertRaises(RuntimeError) as error:
                    MemoryStore(path, encryption_key=b"k" * 32)
            self.assertNotIn("private diagnostic", str(error.exception))
            self.assertFalse(path.exists())

    def test_no_key_preserves_sqlite_compatibility(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "memory.db"
            store = MemoryStore(path, default_project="test")
            store.save("Une entrée de test.")
            self.assertEqual(MemoryStore(path, default_project="test").recent()[0]["content"], "Une entrée de test.")
            with closing(sqlite3.connect(path)) as con:
                self.assertEqual(con.execute("SELECT count(*) FROM entries").fetchone()[0], 1)


@unittest.skipUnless(HAS_SQLCIPHER, "sqlcipher3 facultatif indisponible")
class EncryptionIntegrationTests(unittest.TestCase):
    def test_encrypted_mcp_roundtrip(self):
        from mcp_server import build_server
        import json

        async def run(path):
            server = build_server(path, default_project="test", encryption_key=bytes(range(32)))
            result = await server.call_tool("memory_save", {"content": "Entrée MCP synthétique"})
            if isinstance(result, tuple):
                result = result[0]
            self.assertTrue(json.loads(result[0].text)["ok"])
            reopened = MemoryStore(path, default_project="test", encryption_key=bytes(range(32)))
            self.assertEqual(reopened.recent()[0]["content"], "Entrée MCP synthétique")
            events = reopened.audit_recent()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["action"], "save")
            self.assertNotIn("Entrée MCP synthétique", str(events))

        with tempfile.TemporaryDirectory() as directory:
            asyncio.run(run(Path(directory) / "memory.db"))

    def test_encrypted_audit_failure_rolls_back_mutation(self):
        import sqlcipher3.dbapi2 as sqlcipher

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "memory.db"
            store = MemoryStore(path, default_project="test", encryption_key=bytes(range(32)))
            with store._tx() as con:
                con.execute("""CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events
                               BEGIN SELECT RAISE(ABORT, 'audit rejeté'); END""")
            with self.assertRaises(sqlcipher.DatabaseError):
                store.save("Ne doit pas être enregistrée")
            self.assertEqual(store.recent(), [])
            self.assertEqual(store.audit_recent(), [])

    def test_roundtrip_wrong_key_and_sqlite_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "memory.db"
            key = bytes(range(32))
            store = MemoryStore(path, default_project="test", encryption_key=key)
            store.save("Mémoire chiffrée vérifiable.")
            reopened = MemoryStore(path, default_project="test", encryption_key=key)
            self.assertEqual(reopened.recent()[0]["content"], "Mémoire chiffrée vérifiable.")
            before = path.read_bytes()
            with self.assertRaises(RuntimeError) as error:
                MemoryStore(path, encryption_key=b"z" * 32)
            self.assertNotIn((b"z" * 32).hex(), str(error.exception))
            self.assertEqual(path.read_bytes(), before)
            with closing(sqlite3.connect(path)) as con:
                with self.assertRaises(sqlite3.DatabaseError):
                    con.execute("SELECT * FROM sqlite_master").fetchall()
            self.assertNotEqual(path.read_bytes()[:16], b"SQLite format 3\x00")

    def test_plain_database_is_rejected_without_modification(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "memory.db"
            MemoryStore(path).set_motd("Texte existant")
            before = path.read_bytes()
            with self.assertRaises(ValueError):
                MemoryStore(path, encryption_key=b"k" * 32)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(MemoryStore(path).get_motd(), "Texte existant")

    def test_wal_and_temporary_storage_do_not_expose_markers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "memory.db"
            store = MemoryStore(path, encryption_key=os.urandom(32))
            marker = "WAL_MARKER_" + os.urandom(32).hex()
            con = store._connect()
            try:
                self.assertEqual(con.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
                self.assertEqual(con.execute("PRAGMA temp_store").fetchone()[0], 2)
                con.execute("INSERT INTO meta(key, value) VALUES(?, ?)", ("marker", marker))
                con.commit()
                wal = Path(str(path) + "-wal")
                self.assertTrue(wal.exists())
                self.assertGreater(wal.stat().st_size, 0)
                for file in Path(directory).iterdir():
                    self.assertNotIn(marker.encode(), file.read_bytes())
            finally:
                con.close()

    def test_backup_remains_encrypted_with_keyed_destination(self):
        import sqlcipher3.dbapi2 as sqlcipher

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "memory.db"
            backup = Path(directory) / "backup.db"
            key = bytes(range(32))
            store = MemoryStore(path, default_project="test", encryption_key=key)
            store.save("Donnée de sauvegarde synthétique")
            fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            with closing(store._connect()) as src:
                with closing(sqlcipher.connect(backup)) as dst:
                    dst.execute(f"""PRAGMA key = "x'{key.hex()}'" """)
                    src.backup(dst)
            restored = MemoryStore(backup, default_project="test", encryption_key=key)
            self.assertEqual(restored.recent()[0]["content"], "Donnée de sauvegarde synthétique")
            with closing(sqlite3.connect(backup)) as plain:
                with self.assertRaises(sqlite3.DatabaseError):
                    plain.execute("SELECT * FROM sqlite_master").fetchall()


if __name__ == "__main__":
    unittest.main()
