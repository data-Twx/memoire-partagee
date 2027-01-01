"""Activation de projets MCP depuis le registre : isolation et échecs fermés (bases temporaires)."""
import asyncio
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from memoire.access import AccessRegistry, read_mcp_projects  # noqa: E402
from mcp_server import build_server  # noqa: E402


def _texts(result):
    content = result[0] if isinstance(result, tuple) else result
    return [item.text for item in content]


class MultiProjectRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.access = Path(self.tmp.name) / "access.db"
        self.db = Path(self.tmp.name) / "memo.db"

    def test_enable_disable_roundtrip_and_reader_never_creates_file(self):
        missing = Path(self.tmp.name) / "absent.db"
        self.assertEqual(read_mcp_projects(missing), frozenset())
        self.assertFalse(missing.exists())
        registry = AccessRegistry(self.access)
        self.assertEqual(read_mcp_projects(self.access), frozenset())
        registry.set_mcp_project("/projets/aichat-fr", True)
        self.assertEqual(read_mcp_projects(self.access), frozenset({"/projets/aichat-fr"}))
        registry.set_mcp_project("/projets/aichat-fr", False)
        self.assertEqual(read_mcp_projects(self.access), frozenset())

    def test_invalid_inputs_are_refused(self):
        registry = AccessRegistry(self.access)
        for name in ("", "   ", None, 42, "x" * 513):
            with self.subTest(name=name), self.assertRaises(ValueError):
                registry.set_mcp_project(name, True)
        with self.assertRaises(ValueError):
            registry.set_mcp_project("p", "yes")

    def test_reader_returns_empty_on_corrupt_registry(self):
        self.access.write_bytes(b"not a sqlite database at all")
        self.assertEqual(read_mcp_projects(self.access), frozenset())

    def test_snapshot_exposes_mcp_projects(self):
        registry = AccessRegistry(self.access)
        registry.set_mcp_project("p1", True)
        self.assertEqual(registry.snapshot()["mcp_projects"], ["p1"])


class MultiProjectServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.access = Path(self.tmp.name) / "access.db"
        self.db = Path(self.tmp.name) / "memo.db"
        self.locked = "/projets/locked"
        self.other = "/projets/other"
        self.registry = AccessRegistry(self.access)
        self.server = build_server(self.db, default_project=self.locked, access_db_path=self.access)

    def call(self, name, args):
        return json.loads(_texts(asyncio.run(self.server.call_tool(name, args)))[0])

    def save(self, project, content):
        return self.call("memory_save", {"content": content, "project": project})

    def test_locked_project_always_works_without_registry(self):
        self.assertTrue(self.save("", "verrouillé")["ok"])

    def assertRefused(self, result):
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "Projet hors du périmètre du serveur.")

    def test_other_project_refused_until_enabled_then_isolated(self):
        self.assertRefused(self.save(self.other, "avant"))
        self.registry.set_mcp_project(self.other, True)
        self.assertTrue(self.save(self.other, "dans other")["ok"])
        self.registry.set_mcp_project(self.other, False)
        self.assertRefused(self.save(self.other, "après désactivation"))

    def test_enabled_project_does_not_leak_into_locked_project(self):
        self.registry.set_mcp_project(self.other, True)
        self.save(self.other, "secret other")
        self.save("", "secret locked")
        locked_items = self.call("memory_search", {"query": "secret", "project": ""})
        self.assertNotIn("secret other", json.dumps(locked_items, ensure_ascii=False))
        other_items = self.call("memory_search", {"query": "secret", "project": self.other})
        self.assertIn("secret other", json.dumps(other_items, ensure_ascii=False))
        self.assertNotIn("secret locked", json.dumps(other_items, ensure_ascii=False))


class MultiProjectDashboardTests(unittest.TestCase):
    def test_form_can_enable_project_without_memories(self):
        html = (ROOT / "memoire" / "dashboard.html").read_text(encoding="utf-8")
        self.assertIn('id="mcp-add-form"', html)
        self.assertIn('form.id==="mcp-add-form"', html)
        self.assertIn('"/api/mcp-projects",{project, enabled:true, description}', html)


if __name__ == "__main__":
    unittest.main()
