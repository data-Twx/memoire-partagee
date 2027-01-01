import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from memoire.access import AccessRegistry, resolve_project  # noqa: E402
from memoire.store import MemoryStore  # noqa: E402

CE = "/home/datatwix/devellopement/ComputeEverywhere"
AIC = "/home/datatwix/devellopement/aichat-fr"


class ResolveProjectTests(unittest.TestCase):
    def test_exact_and_short_name_resolve_to_same_path(self):
        known = [CE, AIC]
        self.assertEqual(resolve_project(CE, known), CE)
        self.assertEqual(resolve_project("ComputeEverywhere", known), CE)
        self.assertEqual(resolve_project("computeeverywhere", known), CE)

    def test_unknown_or_ambiguous_is_refused(self):
        self.assertIsNone(resolve_project("inconnu", [CE, AIC]))
        self.assertIsNone(resolve_project("projet", ["/a/projet", "/b/projet"]))


class McpProjectRoutingTests(unittest.TestCase):
    """Même résultat pour le nom court et le chemin complet, côté serveur MCP."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "m.db"
        self.access = Path(self.tmp.name) / "a.db"
        self.registry = AccessRegistry(self.access)
        self.registry.set_mcp_project(CE, True, "chatbot")

    def _save(self, project):
        from mcp_server import build_server
        server = build_server(self.db, default_project=AIC, access_db_path=self.access)
        tool = server._tool_manager._tools["memory_save"].fn
        return tool("fait de test", project=project)

    def test_short_and_full_path_store_same_project(self):
        a = self._save("ComputeEverywhere")
        b = self._save(CE)
        self.assertTrue(a["ok"] and b["ok"])
        store = MemoryStore(self.db, read_only=True)
        with store._tx(readonly=True) as con:
            projects = {r[0] for r in con.execute("SELECT project FROM entries")}
        self.assertEqual(projects, {CE})

    def test_locked_project_short_name_stays_locked(self):
        result = self._save("aichat-fr")
        self.assertTrue(result["ok"])
        store = MemoryStore(self.db, read_only=True)
        with store._tx(readonly=True) as con:
            self.assertEqual({r[0] for r in con.execute("SELECT project FROM entries")}, {AIC})


if __name__ == "__main__":
    unittest.main()
