"""Tests du serveur MCP en mémoire (outils listés/appelés via FastMCP)."""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp_server import build_server, main
from memoire.store import MemoryStore


def _texts(result) -> list[str]:
    if isinstance(result, tuple):
        result = result[0]
    if not isinstance(result, list):
        result = [result]
    return [getattr(x, "text", str(x)) for x in result]


class MCPServerTests(unittest.TestCase):
    def test_tools_roundtrip(self):
        async def scenario():
            with tempfile.TemporaryDirectory() as tmp:
                server = build_server(str(Path(tmp) / "memoire.db"), default_project="/projets/demo",
                                      allow_destructive=True)
                tools = await server.list_tools()
                names = {t.name for t in tools}
                self.assertTrue({"memory_context", "memory_save", "memory_search", "memory_recent",
                                 "memory_get", "memory_forget", "memory_stats"}.issubset(names))
                res = await server.call_tool("memory_save", {
                    "content": "Décision : le dashboard embarque nano en lecture seule via PTY.",
                    "tags": ["dashboard", "nano"], "kind": "decision", "importance": 5,
                })
                saved = json.loads(_texts(res)[0])
                self.assertTrue(saved["ok"])
                ref = saved["ref"]
                self.assertTrue(ref.startswith("M-"))
                # Contexte
                ctx_res = await server.call_tool("memory_context", {"query": "nano lecture seule", "project": "/projets/demo"})
                ctx = _texts(ctx_res)[0]
                self.assertIn(ref, ctx)
                # Recherche
                search_res = await server.call_tool("memory_search", {"query": "dashboard", "project": "/projets/demo"})
                found = json.loads(_texts(search_res)[0])
                self.assertGreaterEqual(found["count"], 1)
                self.assertEqual(found["results"][0]["ref"], ref)
                recent = json.loads(_texts(await server.call_tool("memory_recent", {"project": "/projets/demo"}))[0])
                self.assertEqual(recent["count"], 1)
                # Lecture + oubli
                get_res = await server.call_tool("memory_get", {"entry_id": ref, "project": "/projets/demo"})
                got = json.loads(_texts(get_res)[0])
                self.assertTrue(got["found"])
                self.assertEqual(got["entry"]["kind"], "decision")
                stats = json.loads(_texts(await server.call_tool("memory_stats", {}))[0])
                self.assertEqual(stats["entries_active"], 1)
                self.assertGreater(stats["payload_bytes"], 0)
                forgot = json.loads(_texts(await server.call_tool("memory_forget", {"entry_id": ref, "project": "/projets/demo"}))[0])
                self.assertTrue(forgot["forgotten"])
                # Secret refusé proprement
                bad = json.loads(_texts(await server.call_tool("memory_save", {"content": "sk-" + "a1B2" * 8}))[0])
                self.assertFalse(bad["ok"])
                self.assertIn("secret", bad["error"].lower())

        asyncio.run(scenario())

    def test_project_boundary_and_sensitive_operations(self):
        async def scenario():
            with tempfile.TemporaryDirectory() as tmp:
                db = str(Path(tmp) / "memoire.db")
                store = MemoryStore(db, default_project="a")
                own = store.save("entrée locale")
                other = store.save("entrée privée autre projet", project="b")
                glob = store.save("entrée globale", scope="global")
                server = build_server(db, default_project="a")

                async def call(name, args):
                    return json.loads(_texts(await server.call_tool(name, args))[0])

                for name, args in [
                    ("memory_save", {"content": "intrusion"}),
                    ("memory_search", {"query": "entrée"}),
                    ("memory_recent", {}),
                    ("memory_get", {"entry_id": other["ref"]}),
                    ("memory_forget", {"entry_id": own["ref"]}),
                    ("memory_stats", {}),
                ]:
                    result = await call(name, {**args, "project": "b"})
                    self.assertIn("périmètre", result.get("error", ""))
                ctx = _texts(await server.call_tool("memory_context", {"project": "b"}))[0]
                self.assertIn("périmètre", ctx)
                self.assertFalse((await call("memory_save", {"content": "global", "scope": "global"}))["ok"])
                self.assertFalse((await call("memory_get", {"entry_id": glob["ref"]}))["found"])
                self.assertEqual((await call("memory_recent", {}))["count"], 1)
                stats = await call("memory_stats", {})
                self.assertEqual(stats["entries_active"], 1)
                self.assertEqual(stats["by_project"], {"a": 1})
                self.assertNotIn("db_path", stats)
                self.assertIn("error", await call("memory_stats", {"compact": True}))
                self.assertFalse((await call("memory_forget", {"entry_id": own["ref"], "hard": True}))["forgotten"])
                self.assertIsNotNone(store.get(own["ref"], project="a"))
                privileged = build_server(db, default_project="a", allow_global=True, allow_destructive=True)
                result = json.loads(_texts(await privileged.call_tool("memory_get", {"entry_id": glob["ref"]}))[0])
                self.assertTrue(result["found"])
                self.assertEqual(store._get_raw(glob["id"])["use_count"], 0)
                result = json.loads(_texts(await privileged.call_tool("memory_save", {"content": "nouvelle globale", "scope": "global"}))[0])
                self.assertFalse(result["ok"])
                result = json.loads(_texts(await privileged.call_tool("memory_forget", {"entry_id": glob["ref"]}))[0])
                self.assertFalse(result["forgotten"])
                admin = build_server(db, default_project="a", allow_global=True, allow_destructive=True,
                                     admin_global_write=True)
                result = json.loads(_texts(await admin.call_tool("memory_forget", {"entry_id": glob["ref"]}))[0])
                self.assertTrue(result["forgotten"])

        asyncio.run(scenario())

    def test_http_requires_explicit_opt_in_before_opening_db(self):
        with patch("mcp_server.build_server") as build:
            with self.assertRaises(SystemExit):
                main(["--transport", "streamable-http"])
            build.assert_not_called()
            with self.assertRaises(SystemExit):
                main(["--transport", "streamable-http", "--allow-unauthenticated-http", "--host", "0.0.0.0"])
            build.assert_not_called()
            main(["--transport", "streamable-http", "--allow-unauthenticated-http", "--no-dashboard"])
            build.return_value.run.assert_called_once_with(transport="streamable-http")


if __name__ == "__main__":
    unittest.main()
