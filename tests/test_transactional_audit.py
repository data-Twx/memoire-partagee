"""Contrat de l'audit SQLite transactionnel, sur des bases jetables uniquement."""
from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

from memoire.store import MemoryStore


ROOT = Path(__file__).resolve().parents[1]
CONTENT = "Contenu distinctif confidentiel pour le test transactionnel"
SUMMARY = "Résumé distinctif à ne pas journaliser"
MOTD = "Message permanent distinctif à ne pas journaliser"


class TransactionalAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "test.db"
        self.store = MemoryStore(self.db, default_project="audit-test")

    def rows(self, table):
        with closing(sqlite3.connect(self.db)) as con:
            return con.execute(f'SELECT * FROM "{table}" ORDER BY rowid').fetchall()

    def audit_count(self):
        return len(self.rows("audit_events"))

    def check_increments(self, operation):
        before = self.audit_count()
        result = operation()
        self.assertEqual(self.audit_count(), before + 1)
        return result

    def reject_audit(self):
        with closing(sqlite3.connect(self.db)) as con:
            with con:
                con.execute("""CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events
                               BEGIN SELECT RAISE(ABORT, 'audit rejeté'); END""")

    def test_mutations_are_audited_without_payload(self):
        saved = self.check_increments(lambda: self.store.save(CONTENT, summary=SUMMARY))
        again = self.check_increments(lambda: self.store.save(CONTENT, tags=["nouveau"]))
        self.assertTrue(again["deduplicated"])
        self.assertEqual(saved["id"], again["id"])
        got = self.check_increments(lambda: self.store.get(saved["id"]))
        self.assertEqual(got["use_count"], 1)
        self.check_increments(lambda: self.store.set_motd(MOTD))
        self.check_increments(lambda: self.store.set_motd(""))
        forgotten = self.check_increments(lambda: self.store.forget(saved["id"]))
        self.assertTrue(forgotten["forgotten"])
        other = self.check_increments(lambda: self.store.save("Autre entrée à supprimer définitivement"))
        self.check_increments(lambda: self.store.forget(other["id"], hard=True))

        with closing(sqlite3.connect(self.db)) as con:
            columns = [row[1] for row in con.execute("PRAGMA table_info(audit_events)")]
            events = con.execute("SELECT * FROM audit_events").fetchall()
        self.assertTrue(columns)
        for event in events:
            for value in event:
                rendered = value if isinstance(value, bytes) else str(value).encode()
                for private in (CONTENT, SUMMARY, MOTD):
                    self.assertNotIn(private.encode(), rendered)

    def test_rejected_audit_rolls_back_each_mutation(self):
        saved = self.store.save(CONTENT, summary=SUMMARY)
        self.store.set_motd("Ancien message permanent")
        self.reject_audit()
        operations = [
            lambda: self.store.save("Nouvelle entrée refusée"),
            lambda: self.store.save(CONTENT, summary="Résumé modifié"),
            lambda: self.store.get(saved["id"]),
            lambda: self.store.forget(saved["id"]),
            lambda: self.store.forget(saved["id"], hard=True),
            lambda: self.store.set_motd(MOTD),
            lambda: self.store.set_motd(""),
        ]
        for operation in operations:
            with self.subTest(operation=operation):
                before = (self.rows("entries"), self.rows("meta"), self.rows("audit_events"))
                with self.assertRaises(sqlite3.DatabaseError):
                    operation()
                self.assertEqual((self.rows("entries"), self.rows("meta"),
                                  self.rows("audit_events")), before)

    def test_silently_discarded_or_modified_event_rolls_back_mutation(self):
        triggers = [
            "CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(IGNORE); END",
            "CREATE TRIGGER reject_audit AFTER INSERT ON audit_events BEGIN DELETE FROM audit_events WHERE id=NEW.id; END",
            "CREATE TRIGGER reject_audit AFTER INSERT ON audit_events BEGIN UPDATE audit_events SET result='altered' WHERE id=NEW.id; END",
        ]
        for trigger in triggers:
            with self.subTest(trigger=trigger), tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "db"
                store = MemoryStore(db, default_project="audit-test")
                with closing(sqlite3.connect(db)) as con, con:
                    con.execute(trigger)
                with self.assertRaisesRegex(RuntimeError, "non confirmée"):
                    store.save("Ne doit pas être enregistrée")
                self.assertEqual(store.recent(), [])
                self.assertEqual(store.audit_recent(), [])

    def test_existing_database_without_audit_is_not_migrated(self):
        legacy = Path(self.tmp.name) / "legacy.db"
        legacy.touch(mode=0o600)
        with closing(sqlite3.connect(legacy)) as con:
            con.executescript("""
                CREATE TABLE entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, payload BLOB NOT NULL,
                    scope TEXT NOT NULL DEFAULT 'project', project TEXT NOT NULL DEFAULT '',
                    content_hash TEXT NOT NULL, created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL, last_used_at TEXT,
                    use_count INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1
                );
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
                INSERT INTO meta VALUES ('schema_version', '1');
            """)
        old = MemoryStore(legacy, default_project="audit-test")
        entry = old.save("Entrée de base historique")
        self.assertIsNotNone(old.get(entry["id"]))
        with closing(sqlite3.connect(legacy)) as con:
            names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            version = con.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0]
        self.assertNotIn("audit_events", names)
        self.assertEqual(version, "1")

    def test_incomplete_existing_database_is_not_initialized_as_legacy(self):
        incomplete = Path(self.tmp.name) / "incomplete.db"
        incomplete.touch(mode=0o600)
        with self.assertRaisesRegex(RuntimeError, "incomplète"):
            MemoryStore(incomplete)
        self.assertEqual(incomplete.read_bytes(), b"")
        with closing(sqlite3.connect(incomplete)) as con:
            names = {row[0] for row in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
        self.assertNotIn("entries", names)
        self.assertNotIn("audit_events", names)

    def test_missing_table_or_marker_blocks_mutations_on_reopen(self):
        for missing in ("audit_events", "marker"):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "db"
                store = MemoryStore(db, default_project="audit-test")
                saved = store.save("Entrée de vérification")
                with closing(sqlite3.connect(db)) as con, con:
                    if missing == "audit_events":
                        con.execute("DROP TABLE audit_events")
                    else:
                        con.execute("DELETE FROM meta WHERE key='audit_enabled'")
                reopened = MemoryStore(db, default_project="audit-test")
                with self.assertRaises((RuntimeError, sqlite3.DatabaseError)):
                    reopened.forget(saved["id"])
                with closing(sqlite3.connect(db)) as con:
                    self.assertEqual(con.execute("SELECT active FROM entries").fetchone()[0], 1)

    def test_cli_and_mcp_share_transactional_audit(self):
        from mcp_server import build_server

        def cli(*args):
            return subprocess.run(
                [sys.executable, str(ROOT / "memoire.py"), "--db", str(self.db),
                 "--project", "audit-test", *args],
                capture_output=True, text=True, check=True,
            )

        self.check_increments(lambda: cli("add", "Entrée créée par la CLI"))
        entry_id = self.rows("entries")[0][0]
        self.check_increments(lambda: cli("get", str(entry_id)))
        self.check_increments(lambda: cli("motd", "--set", MOTD))
        self.check_increments(lambda: cli("forget", str(entry_id)))

        async def scenario():
            server = build_server(self.db, default_project="audit-test", allow_destructive=True)

            async def call(name, args):
                result = await server.call_tool(name, args)
                if isinstance(result, tuple):
                    result = result[0]
                return json.loads(result[0].text)

            before = self.audit_count()
            saved = await call("memory_save", {"content": "Entrée créée par MCP"})
            self.assertTrue(saved["ok"])
            self.assertEqual(self.audit_count(), before + 1)
            before = self.audit_count()
            self.assertTrue((await call("memory_get", {"entry_id": saved["ref"]}))["found"])
            self.assertEqual(self.audit_count(), before + 1)
            before = self.audit_count()
            self.assertTrue((await call("memory_forget", {"entry_id": saved["ref"]}))["forgotten"])
            self.assertEqual(self.audit_count(), before + 1)

        asyncio.run(scenario())

    def test_concurrent_saves_have_one_event_each(self):
        before = self.audit_count()
        with ThreadPoolExecutor(max_workers=4) as executor:
            records = list(executor.map(
                lambda n: self.store.save(f"Entrée concurrente numéro {n}"), range(8)
            ))
        self.assertEqual(len({record["id"] for record in records}), 8)
        self.assertEqual(self.audit_count(), before + 8)

    def test_concurrent_first_open_never_creates_legacy_database(self):
        db = Path(self.tmp.name) / "new-concurrent.db"
        def create(n):
            return MemoryStore(db, default_project="audit-test").save(f"Initialisation concurrente {n}")
        with ThreadPoolExecutor(max_workers=4) as executor:
            records = list(executor.map(create, range(4)))
        self.assertEqual(len({record["id"] for record in records}), 4)
        with closing(sqlite3.connect(db)) as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0], 4)
            self.assertEqual(con.execute("SELECT value FROM meta WHERE key='audit_enabled'").fetchone()[0], "1")


if __name__ == "__main__":
    unittest.main()
