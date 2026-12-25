"""Test d'intégration réel : client MCP stdio ↔ serveur mcp_server.py."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class MCPStdioTests(unittest.TestCase):
    def test_stdio_roundtrip(self):
        try:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
        except Exception as exc:  # pragma: no cover
            self.skipTest(f"SDK mcp absent : {exc}")

        async def scenario():
            with tempfile.TemporaryDirectory() as tmp:
                db = str(Path(tmp) / "memoire.db")
                params = StdioServerParameters(
                    command=sys.executable,
                    args=["mcp_server.py", "--db", db, "--project", "/projets/stdio"],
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

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
