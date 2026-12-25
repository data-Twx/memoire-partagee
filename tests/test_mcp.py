"""Tests du serveur MCP en mémoire (outils listés/appelés via FastMCP)."""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from mcp_server import build_server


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
                server = build_server(str(Path(tmp) / "memoire.db"), default_project="/projets/demo")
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


if __name__ == "__main__":
    unittest.main()
