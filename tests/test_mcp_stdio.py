"""Test d'intégration réel : client MCP stdio ↔ serveur mcp_server.py."""
from __future__ import annotations

import asyncio
from contextlib import closing
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class MCPStdioTests(unittest.TestCase):
    def test_synthetic_trust_test_refuses_isolation_breaches(self):
        for extra in (["--db", "/tmp/x.db"], ["--project", "p"],
                      ["--transport", "streamable-http", "--allow-unauthenticated-http"],
                      ["--secure-pilot"], ["--allow-global"],
                      ["--allow-destructive"], ["--encrypted-key-fd", "3"],
                      ["--audit-log", "/tmp/a.jsonl"]):
            with self.subTest(extra=extra):
                result = subprocess.run(
                    [sys.executable, "mcp_server.py", "--synthetic-trust-test", *extra],
                    cwd=str(ROOT), env=os.environ.copy(), capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("isolé", result.stderr)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography facultatif indisponible")
    def test_stdio_synthetic_trust_test_mode(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async def scenario():
            params = StdioServerParameters(
                command=sys.executable,
                args=["mcp_server.py", "--synthetic-trust-test"],
                env=os.environ.copy(), cwd=str(ROOT),
            )
            async with stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    self.assertEqual({tool.name for tool in tools.tools},
                                     {"synth_submit", "synth_status"})
                    request_id = "a" * 64
                    submitted = await session.call_tool(
                        "synth_submit", {"id": request_id, "action": "synthetic-append"})
                    payload = json.loads(submitted.content[0].text)
                    self.assertEqual(payload["state"], "confirmed_trust_verified")
                    status = await session.call_tool("synth_status", {"id": request_id})
                    self.assertEqual(json.loads(status.content[0].text), payload)
                    rejected = await session.call_tool(
                        "synth_submit", {"id": request_id, "action": "synthetic-alternate"})
                    self.assertEqual(json.loads(rejected.content[0].text)["error"], "REJECTED")

        asyncio.run(scenario())
    @unittest.skip("Profil pilote désactivé jusqu'à l'intégration des garanties requises")
    @unittest.skipUnless(importlib.util.find_spec("sqlcipher3"), "SQLCipher facultatif indisponible")
    def test_stdio_secure_pilot_with_inherited_descriptor(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        async def scenario():
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                key = root / "synthetic.key"
                key.write_bytes(bytes(range(32)))
                key.chmod(0o600)
                db = root / "encrypted.db"
                anchor = root / "anchor.json"
                import mcp_server
                from memoire.store import MemoryStore
                anchor.write_text(json.dumps(mcp_server.EMPTY_CHECKPOINT))
                anchor.chmod(0o600)
                mcp_server.build_server(db, default_project="test", encryption_key=bytes(range(32)),
                                        secure_pilot=True, trusted_checkpoint_file=anchor, pilot_bootstrap=True)
                anchor.write_text(json.dumps(MemoryStore(db, encryption_key=bytes(range(32)),
                                                        read_only=True).audit_checkpoint()))
                wrapper = root / "launcher.py"
                wrapper.write_text(
                    "import os,sys\n"
                    "fd=os.open(sys.argv[1], os.O_RDONLY)\n"
                    "os.set_inheritable(fd, True)\n"
                    "os.execv(sys.executable, [sys.executable, 'mcp_server.py', '--db', "
                    "sys.argv[2], '--project', 'test', '--encrypted-key-fd', str(fd), '--secure-pilot', "
                    "'--trusted-checkpoint-file', sys.argv[3]])\n"
                )
                params = StdioServerParameters(
                    command=sys.executable, args=[str(wrapper), str(key), str(db), str(anchor)],
                    env=os.environ.copy(), cwd=str(ROOT),
                )
                async with stdio_client(params) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        res = await session.call_tool("memory_save", {"content": "Entrée stdio synthétique"})
                        self.assertTrue(json.loads(res.content[0].text)["ok"])
                with closing(sqlite3.connect(db)) as con:
                    with self.assertRaises(sqlite3.DatabaseError):
                        con.execute("SELECT * FROM sqlite_master").fetchall()

        asyncio.run(scenario())

    def test_stdio_secure_pilot_fails_before_database_access(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for existing in (False, True):
                for bootstrap in (False, True):
                    with self.subTest(existing=existing, bootstrap=bootstrap):
                        db = root / f"pilot-{existing}-{bootstrap}.db"
                        if existing:
                            db.write_bytes(b"synthetic untouched database")
                        args = [sys.executable, "mcp_server.py", "--secure-pilot",
                                "--db", str(db), "--project", "test",
                                "--encrypted-key-fd", "999999",
                                "--trusted-checkpoint-file", str(root / "absent")]
                        if bootstrap:
                            args.append("--pilot-bootstrap")
                        result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=15)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(result.stdout, "")
                        self.assertIn("identité authentifiée", result.stderr)
                        self.assertIn("témoin externe anti-retour", result.stderr)
                        if existing:
                            self.assertEqual(db.read_bytes(), b"synthetic untouched database")
                        else:
                            self.assertFalse(db.exists())
                        self.assertEqual(sorted(p.name for p in root.iterdir()),
                                         sorted(f"pilot-True-{b}.db" for b in (False, True)
                                                if (root / f"pilot-True-{b}.db").exists()))

    def test_stdio_roundtrip(self):
        try:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
        except Exception as exc:  # pragma: no cover
            self.skipTest(f"SDK mcp absent : {exc}")

        async def scenario():
            with tempfile.TemporaryDirectory() as tmp:
                db = str(Path(tmp) / "memoire.db")
                audit = Path(tmp) / "audit.jsonl"
                params = StdioServerParameters(
                    command=sys.executable,
                    args=["mcp_server.py", "--db", db, "--project", "/projets/stdio",
                          "--audit-log", str(audit), "--no-dashboard"],
                    env=os.environ.copy(),
                    cwd=str(ROOT),
                )
                async with stdio_client(params) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        init = await session.initialize()
                        self.assertEqual(init.serverInfo.name, "memoire-partagee")
                        tools = await session.list_tools()
                        names = {t.name for t in tools.tools}
                        self.assertIn("memory_save", names)
                        self.assertIn("memory_context", names)
                        res = await session.call_tool("memory_save", {
                            "content": "Via stdio : la mémoire partagée MCP fonctionne.",
                            "tags": ["stdio"], "kind": "test",
                        })
                        saved = json.loads(res.content[0].text)
                        self.assertTrue(saved["ok"])
                        self.assertEqual(saved["project"], "/projets/stdio")
                        res = await session.call_tool("memory_context", {"query": "stdio memoire"})
                        self.assertIn(saved["ref"], res.content[0].text)
                events = [json.loads(line) for line in audit.read_text().splitlines()]
                self.assertEqual([(event["operation"], event["phase"]) for event in events],
                                 [("memory_save", "attempt"), ("memory_save", "success"),
                                  ("memory_context", "attempt"), ("memory_context", "success")])

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
