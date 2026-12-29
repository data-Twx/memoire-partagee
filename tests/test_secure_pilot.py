"""Tests isolés du profil strict ; aucun serveur réseau ni base réelle."""
import asyncio
import builtins
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import mcp_server
from memoire.store import MemoryStore

try:
    import sqlcipher3.dbapi2  # noqa: F401
except ImportError:
    HAS_SQLCIPHER = False
else:
    HAS_SQLCIPHER = True


@unittest.skip("Profil pilote désactivé jusqu'à l'intégration des garanties requises")
class PilotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "pilot.db"
        self.anchor = Path(self.tmp.name) / "anchor.json"
        self.write_anchor(mcp_server.EMPTY_CHECKPOINT)

    def write_anchor(self, value):
        self.anchor.write_text(json.dumps(value))
        self.anchor.chmod(0o600)

    def fail_main(self, args, expected):
        error = io.StringIO()
        with contextlib.redirect_stderr(error), self.assertRaises(SystemExit):
            mcp_server.main(args)
        self.assertIn(expected, error.getvalue())
        self.assertFalse(self.db.exists())

    def test_explicit_requirements_and_forbidden_options(self):
        base = ["--secure-pilot", "--db", str(self.db), "--project", "p",
                "--encrypted-key-fd", "3", "--trusted-checkpoint-file", str(self.anchor)]
        self.fail_main(["--secure-pilot"], "--db")
        with mock.patch.dict(os.environ, {"MEMOIRE_PROJET": "p"}):
            self.fail_main(["--secure-pilot", "--db", str(self.db)], "--project")
        self.fail_main(["--secure-pilot", "--db", str(self.db), "--project", " "], "--project")
        self.fail_main(base[:5], "--encrypted-key-fd")
        self.fail_main(base[:-2], "--trusted-checkpoint-file")
        for option in ("--allow-global", "--admin-global-write", "--allow-destructive",
                       "--allow-unauthenticated-http"):
            self.fail_main(base + [option], "interdit")
        self.fail_main(base + ["--transport", "streamable-http"], "interdit")

    def test_missing_engine_fails_without_fallback(self):
        original = builtins.__import__

        def guarded(name, *args, **kwargs):
            if name == "sqlcipher3.dbapi2":
                raise ImportError("private")
            return original(name, *args, **kwargs)

        with mock.patch("mcp_server.read_encryption_key", return_value=b"k" * 32), \
             mock.patch("builtins.__import__", side_effect=guarded):
            self.fail_main(["--secure-pilot", "--db", str(self.db), "--project", "p",
                            "--encrypted-key-fd", "3", "--trusted-checkpoint-file", str(self.anchor),
                            "--pilot-bootstrap"], "SQLCipher indisponible")

    def test_checkpoint_file_safety(self):
        args = ["--secure-pilot", "--db", str(self.db), "--project", "p",
                "--encrypted-key-fd", "3", "--trusted-checkpoint-file", str(self.anchor),
                "--pilot-bootstrap"]
        with mock.patch("mcp_server.read_encryption_key", return_value=b"k" * 32):
            self.anchor.unlink()
            self.fail_main(args, "Échec")
            self.anchor.write_text('{"version":1,"version":1}')
            self.anchor.chmod(0o600)
            self.fail_main(args, "Échec")
            self.anchor.write_text("x" * 4097)
            self.fail_main(args, "Échec")
            self.write_anchor(mcp_server.EMPTY_CHECKPOINT)
            self.anchor.chmod(0o666)
            self.fail_main(args, "Échec")
            self.anchor.chmod(0o444)
            self.assertEqual(mcp_server._read_trusted_checkpoint(self.anchor), mcp_server.EMPTY_CHECKPOINT)
            self.anchor.unlink()
            self.anchor.symlink_to(self.db)
            self.fail_main(args, "Échec")

    def test_build_server_cannot_bypass_pilot_guards(self):
        for kwargs in ({"default_project": "p"}, {"default_project": " "},
                       {"default_project": "p", "encryption_key": b"k" * 31},
                       {"default_project": "p", "encryption_key": b"k" * 32, "allow_global": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                mcp_server.build_server(self.db, secure_pilot=True, **kwargs)
        self.assertFalse(self.db.exists())

    def test_audit_file_cannot_overwrite_trusted_checkpoint(self):
        opts = dict(default_project="p", encryption_key=b"k" * 32,
                    secure_pilot=True, trusted_checkpoint_file=self.anchor,
                    pilot_bootstrap=True)
        with self.assertRaisesRegex(ValueError, "distinct du fichier d'ancrage"):
            mcp_server.build_server(self.db, audit_log=self.anchor, **opts)
        alias = self.anchor.with_name("hardlink.json")
        os.link(self.anchor, alias)
        with self.assertRaisesRegex(ValueError, "distinct du fichier d'ancrage"):
            mcp_server.build_server(self.db, audit_log=alias, **opts)
        self.assertFalse(self.db.exists())


@unittest.skipUnless(HAS_SQLCIPHER, "sqlcipher3 facultatif indisponible")
class PilotCipherTests(PilotTests):
    key = bytes(range(32))

    def test_startup_isolation_and_transactional_audit(self):
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, self.key)
            os.close(write_fd)
            with mock.patch.object(mcp_server.FastMCP, "run") as run:
                self.assertEqual(mcp_server.main(["--secure-pilot", "--db", str(self.db),
                    "--project", "p", "--encrypted-key-fd", str(read_fd),
                    "--trusted-checkpoint-file", str(self.anchor), "--pilot-bootstrap"]), 0)
                run.assert_not_called()
        finally:
            os.close(read_fd)

        store = MemoryStore(self.db, encryption_key=self.key, read_only=True)
        self.write_anchor(store.audit_checkpoint())
        server = mcp_server.build_server(self.db, default_project="p",
                                         encryption_key=self.key, secure_pilot=True,
                                         trusted_checkpoint_file=self.anchor)
        with self.assertRaisesRegex(ValueError, "transports réseau"):
            server.run(transport="streamable-http")
        for app in (server.sse_app, server.streamable_http_app):
            with self.assertRaisesRegex(ValueError, "transports réseau"):
                app()
        for run in (server.run_sse_async, server.run_streamable_http_async):
            with self.assertRaisesRegex(ValueError, "transports réseau"):
                asyncio.run(run())
        async def call(name, args):
            result = await server.call_tool(name, args)
            if isinstance(result, tuple):
                result = result[0]
            return json.loads(result[0].text)

        saved = asyncio.run(call("memory_save", {"content": "Entrée du pilote"}))
        self.assertTrue(saved["ok"])
        self.assertFalse(asyncio.run(call("memory_save", {"content": "global", "scope": "global"}))["ok"])
        self.assertIn("error", asyncio.run(call("memory_recent", {"project": "autre"})))
        self.assertFalse(asyncio.run(call("memory_forget", {"entry_id": saved["ref"]}))["forgotten"])
        self.assertIn("error", asyncio.run(call("memory_stats", {"compact": True})))
        self.assertEqual(len(MemoryStore(self.db, encryption_key=self.key).audit_recent()), 2)

    def test_legacy_or_bad_audit_rejected_without_migration(self):
        for alteration in ("legacy", "table", "marker", "schema", "trigger"):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "db"
                store = MemoryStore(path, default_project="p", encryption_key=self.key)
                store.save("synthetic", project="p")
                self.write_anchor(store.audit_checkpoint())
                with store._tx() as con:
                    if alteration in ("legacy", "table"):
                        con.execute("DROP TABLE audit_events")
                    if alteration == "legacy":
                        con.execute("DELETE FROM meta WHERE key='audit_enabled'")
                    elif alteration == "marker":
                        con.execute("UPDATE meta SET value='0' WHERE key='audit_enabled'")
                    elif alteration == "schema":
                        con.execute("ALTER TABLE audit_events ADD COLUMN extra TEXT")
                    elif alteration == "trigger":
                        con.execute("CREATE TRIGGER ignore_audit BEFORE INSERT ON audit_events "
                                    "BEGIN SELECT RAISE(IGNORE); END")
                with self.assertRaisesRegex(ValueError, "Journal transactionnel"):
                    mcp_server.build_server(path, default_project="p", encryption_key=self.key,
                                            secure_pilot=True, trusted_checkpoint_file=self.anchor)
                with store._tx(readonly=True) as con:
                    if alteration in ("legacy", "table"):
                        self.assertIsNone(con.execute("SELECT name FROM sqlite_master WHERE name='audit_events'").fetchone())
                    elif alteration == "marker":
                        self.assertEqual(con.execute("SELECT value FROM meta WHERE key='audit_enabled'").fetchone()[0], "0")

    def test_unusable_audit_recent_prevents_start(self):
        store = MemoryStore(self.db, encryption_key=self.key)
        store.save("synthetic", project="p")
        self.write_anchor(store.audit_checkpoint())
        with mock.patch.object(MemoryStore, "audit_recent", side_effect=RuntimeError("échec")) as audit, \
             mock.patch("mcp_server.read_encryption_key", return_value=self.key), \
             mock.patch.object(mcp_server.FastMCP, "run") as run, \
             contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            mcp_server.main(["--secure-pilot", "--db", str(self.db), "--project", "p",
                             "--encrypted-key-fd", "3", "--trusted-checkpoint-file", str(self.anchor)])
        audit.assert_called_once_with(limit=1)
        run.assert_not_called()

    def test_wrong_key_fails_before_run(self):
        store = MemoryStore(self.db, encryption_key=self.key)
        store.save("synthetic", project="p")
        self.write_anchor(store.audit_checkpoint())
        with mock.patch("mcp_server.read_encryption_key", return_value=b"z" * 32), \
             mock.patch.object(mcp_server.FastMCP, "run") as run, \
             contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            mcp_server.main(["--secure-pilot", "--db", str(self.db), "--project", "p",
                             "--encrypted-key-fd", "3", "--trusted-checkpoint-file", str(self.anchor)])
        run.assert_not_called()

    def test_bootstrap_refusals_and_database_substitution(self):
        options = dict(default_project="p", encryption_key=self.key, secure_pilot=True,
                       trusted_checkpoint_file=self.anchor)
        with self.assertRaises(ValueError):
            mcp_server.build_server(self.db, **options)
        self.assertFalse(self.db.exists())
        bootstrap = mcp_server.build_server(self.db, pilot_bootstrap=True, **options)
        with self.assertRaisesRegex(ValueError, "bootstrap"):
            bootstrap.run()
        with self.assertRaisesRegex(ValueError, "bootstrap"):
            asyncio.run(bootstrap.call_tool("memory_recent", {}))
        with self.assertRaisesRegex(ValueError, "bootstrap"):
            asyncio.run(bootstrap.run_stdio_async())
        self.assertEqual(bootstrap._tool_manager.list_tools(), [])
        with self.assertRaises(ValueError):
            mcp_server.build_server(self.db, pilot_bootstrap=True, **options)
        first = MemoryStore(self.db, encryption_key=self.key, read_only=True).audit_checkpoint()
        second_db = self.db.with_name("second.db")
        mcp_server.build_server(second_db, pilot_bootstrap=True, **options)
        second = MemoryStore(second_db, encryption_key=self.key, read_only=True).audit_checkpoint()
        self.assertNotEqual(first, second)
        self.write_anchor(first)
        with self.assertRaisesRegex(ValueError, "ancrage"):
            mcp_server.build_server(second_db, **options)
        self.write_anchor({**first, "sha256": "0" * 64})
        with self.assertRaisesRegex(ValueError, "ancrage"):
            mcp_server.build_server(self.db, **options)
        self.write_anchor(first)
        store = MemoryStore(self.db, encryption_key=self.key)
        with store._tx() as con:
            con.execute("DELETE FROM audit_events")
        with self.assertRaisesRegex(ValueError, "ancrage"):
            mcp_server.build_server(self.db, **options)

    def test_checkpoint_rejection_precedes_initialization(self):
        store = MemoryStore(self.db, encryption_key=self.key)
        store.save("premier", project="p")
        old = store.audit_checkpoint()
        store.save("second", project="p")
        self.write_anchor(store.audit_checkpoint())
        with store._tx() as con:
            con.execute("DELETE FROM audit_events WHERE id > ?", (old["max_id"],))
        with mock.patch.object(MemoryStore, "_init_db", side_effect=AssertionError("initialisation interdite")) as init:
            with self.assertRaisesRegex(ValueError, "ancrage"):
                mcp_server.build_server(self.db, default_project="p", encryption_key=self.key,
                                        secure_pilot=True, trusted_checkpoint_file=self.anchor)
            init.assert_not_called()


class PilotFailClosedTests(unittest.TestCase):
    def test_checkpoint_reader_rejects_unsafe_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "checkpoint.json"
            path.write_text(json.dumps(mcp_server.EMPTY_CHECKPOINT))
            path.chmod(0o444)
            self.assertEqual(mcp_server._read_trusted_checkpoint(path), mcp_server.EMPTY_CHECKPOINT)
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                mcp_server._read_trusted_checkpoint(path)
            path.chmod(0o600)
            path.write_text('{"version":1,"version":1}')
            with self.assertRaises(ValueError):
                mcp_server._read_trusted_checkpoint(path)
            alias = Path(tmp) / "alias"
            alias.symlink_to(path)
            with self.assertRaises(ValueError):
                mcp_server._read_trusted_checkpoint(alias)

    def test_build_server_refuses_before_any_io(self):
        for bootstrap in (False, True):
            with self.subTest(bootstrap=bootstrap), \
                 mock.patch("mcp_server.MemoryStore") as store, \
                 mock.patch("mcp_server._read_trusted_checkpoint") as checkpoint, \
                 mock.patch("mcp_server.FastMCP") as server:
                with self.assertRaisesRegex(ValueError, "identité authentifiée.*témoin externe anti-retour"):
                    mcp_server.build_server("/inaccessible/pilot.db", default_project="p",
                                            encryption_key=b"k" * 32, secure_pilot=True,
                                            trusted_checkpoint_file="/inaccessible/checkpoint",
                                            pilot_bootstrap=bootstrap)
                store.assert_not_called()
                checkpoint.assert_not_called()
                server.assert_not_called()

    def test_cli_refuses_before_key_or_server(self):
        for bootstrap in (False, True):
            args = ["--secure-pilot", "--db", "/inaccessible/pilot.db", "--project", "p",
                    "--encrypted-key-fd", "3", "--trusted-checkpoint-file", "/inaccessible/checkpoint"]
            if bootstrap:
                args.append("--pilot-bootstrap")
            error = io.StringIO()
            with self.subTest(bootstrap=bootstrap), \
                 mock.patch("mcp_server.read_encryption_key") as key, \
                 mock.patch("mcp_server.build_server") as server, \
                 contextlib.redirect_stderr(error), self.assertRaises(SystemExit) as exc:
                mcp_server.main(args)
            self.assertNotEqual(exc.exception.code, 0)
            self.assertIn("identité authentifiée", error.getvalue())
            self.assertIn("témoin externe anti-retour", error.getvalue())
            key.assert_not_called()
            server.assert_not_called()


if __name__ == "__main__":
    unittest.main()
