"""Tests isolés du journal d'audit MCP."""
import asyncio
import json
import multiprocessing
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp_server import build_server
from memoire.audit import AuditError, AuditLog
from memoire.store import MemoryStore


def writer(path):
    log = AuditLog(path)
    for _ in range(30):
        log.write("memory_get", "attempt")


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp/opencode")
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "audit.jsonl"
        self.db = Path(self.tmp.name) / "test.db"

    def events(self):
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def test_calls_redaction_authorization_and_invalid_arguments(self):
        async def run():
            server = build_server(self.db, default_project="local", audit_log=self.path)
            for name, args in [
                ("memory_save", {"content": "texte privé", "project": "autre"}),
                ("memory_forget", {"entry_id": "M-1"}),
                ("memory_get", {"entry_id": "M-1"}),
                ("memory_search", {"query": "requête privée"}),
            ]:
                await server.call_tool(name, args)
            with self.assertRaises(Exception):
                await server.call_tool("memory_save", {})
            with self.assertRaises(Exception):
                await server.call_tool("memory_secret_libre", {})
        asyncio.run(run())
        events = self.events()
        self.assertEqual(len(events), 12)
        self.assertEqual([e["phase"] for e in events],
                         ["attempt", "error", "attempt", "error", "attempt", "success",
                          "attempt", "success", "attempt", "error", "attempt", "error"])
        self.assertEqual(events[-1]["operation"], "memory_unknown")
        self.assertTrue(all(set(e) == {"timestamp", "operation", "phase", "request_id"} for e in events))
        for i in range(0, len(events), 2):
            self.assertEqual(events[i]["request_id"], events[i + 1]["request_id"])
        self.assertEqual(len({events[i]["request_id"] for i in range(0, len(events), 2)}), 6)
        for value in ("texte privé", "autre", "M-1", "requête privée", "secret_libre"):
            self.assertNotIn(value, self.path.read_text())
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_unsafe_files_refused(self):
        self.path.write_text("")
        self.path.chmod(0o644)
        with self.assertRaises(AuditError):
            AuditLog(self.path)
        self.path.unlink()
        self.path.symlink_to(self.db)
        with self.assertRaises(AuditError):
            AuditLog(self.path)
        self.assertFalse(self.db.exists())

    def test_journal_never_targets_database_or_sidecars(self):
        build_server(self.db, default_project="local")
        before = self.db.read_bytes()
        for path in (self.db, Path(str(self.db) + "-wal"), Path(str(self.db) + "-shm")):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    build_server(self.db, default_project="local", audit_log=path)
        self.assertEqual(self.db.read_bytes(), before)

    def test_failure_blocks_mutation_and_get(self):
        async def run():
            server = build_server(self.db, default_project="local", audit_log=self.path)
            self.path.chmod(0o644)
            with self.assertRaises(AuditError):
                await server.call_tool("memory_save", {"content": "ne doit pas être enregistrée"})
            with self.assertRaises(AuditError):
                await server.call_tool("memory_get", {"entry_id": "1"})
            self.path.chmod(0o600)
            result = await server.call_tool("memory_stats", {})
            self.assertIn('"entries_active": 0', str(result))
        asyncio.run(run())

    def test_sensitive_requests_are_distinguished_even_if_denied(self):
        async def run():
            server = build_server(self.db, default_project="local", audit_log=self.path)
            await server.call_tool("memory_forget", {"entry_id": "1", "hard": True})
            await server.call_tool("memory_stats", {"compact": True})
        asyncio.run(run())
        self.assertEqual([(event["operation"], event["phase"]) for event in self.events()],
                         [("memory_forget_hard", "attempt"), ("memory_forget_hard", "error"),
                          ("memory_compact", "attempt"), ("memory_compact", "error")])

    def test_failure_on_result_reported(self):
        async def run():
            server = build_server(self.db, default_project="local", audit_log=self.path)
            original = AuditLog.write
            def failing(log, operation, phase, request_id=None):
                if phase != "attempt":
                    raise AuditError("indisponible")
                return original(log, operation, phase, request_id)
            with patch.object(AuditLog, "write", failing):
                with self.assertRaisesRegex(AuditError, "résultat incertain"):
                    await server.call_tool("memory_save", {"content": "mutation possible"})
            self.assertEqual([e["phase"] for e in self.events()], ["attempt"])
            store = MemoryStore(self.db, default_project="local")
            self.assertEqual(len(store.recent()), 1)
            self.assertEqual(store.audit_recent()[0]["action"], "save")
        asyncio.run(run())

    def test_concurrent_processes(self):
        AuditLog(self.path)
        processes = [multiprocessing.Process(target=writer, args=(self.path,)) for _ in range(4)]
        for process in processes:
            process.start()
        for process in processes:
            process.join()
            self.assertEqual(process.exitcode, 0)
        self.assertEqual(len(self.events()), 120)


if __name__ == "__main__":
    unittest.main()
