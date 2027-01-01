import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from memoire.access import AccessRegistry, project_mentions  # noqa: E402
from memoire.store import MemoryStore  # noqa: E402

LOCKED = "/srv/atelier"
OTHER = "/srv/bibliotheque"


class ProjectMentionsTests(unittest.TestCase):
    def test_full_path_and_distinctive_short_name(self):
        known = [LOCKED, OTHER]
        self.assertEqual(project_mentions("voir /srv/bibliotheque/x", known), [OTHER])
        self.assertEqual(project_mentions("maj de Bibliotheque ce matin", known), [OTHER])
        self.assertEqual(project_mentions("atelier et bibliotheque", known), [LOCKED, OTHER])

    def test_exclude_and_generic_names(self):
        known = [LOCKED, OTHER, "/srv/local", "/x/demo"]
        self.assertEqual(project_mentions("atelier seul", known, exclude=LOCKED), [])
        # Noms courts génériques (moins de 6 caractères) ignorés, chemins complets retenus.
        self.assertEqual(project_mentions("mode local et demo", known), [])
        self.assertEqual(project_mentions("voir /x/demo", known), ["/x/demo"])


class ProjectCheckToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "m.db"
        self.access = Path(self.tmp.name) / "a.db"
        AccessRegistry(self.access).set_mcp_project(OTHER, True, "autre projet")

    def _server(self, mode=None):
        from mcp_server import build_server
        return build_server(self.db, default_project=LOCKED, access_db_path=self.access,
                            project_check=mode)

    def _tool(self, server, name):
        return server._tool_manager._tools[name].fn

    def _projects(self):
        store = MemoryStore(self.db, read_only=True)
        with store._tx(readonly=True) as con:
            return [r[0] for r in con.execute("SELECT project FROM entries")]

    def test_warn_mode_reports_mention_without_blocking(self):
        save = self._tool(self._server("warn"), "memory_save")
        result = save("Le correctif de Bibliotheque est déployé.")
        self.assertTrue(result["ok"])
        self.assertEqual(result["project"], LOCKED)
        self.assertIn("bibliotheque", result["warning"].lower())
        self.assertEqual(result["suggested_projects"], [OTHER])
        self.assertEqual(self._projects(), [LOCKED])

    def test_explicit_project_and_clean_content_have_no_warning(self):
        save = self._tool(self._server("warn"), "memory_save")
        explicit = save("Le correctif de Bibliotheque est déployé.", project=OTHER)
        self.assertTrue(explicit["ok"])
        self.assertEqual(explicit["project"], OTHER)
        self.assertNotIn("warning", explicit)
        clean = save("Le correctif est déployé.")
        self.assertTrue(clean["ok"])
        self.assertNotIn("warning", clean)

    def test_short_name_and_path_give_same_project(self):
        save = self._tool(self._server("off"), "memory_save")
        self.assertEqual(save("un fait", project="bibliotheque")["project"], OTHER)
        self.assertEqual(save("un autre fait", project=OTHER)["project"], OTHER)

    def test_strict_mode_refuses_before_saving(self):
        save = self._tool(self._server("strict"), "memory_save")
        result = save("Le correctif de Bibliotheque est déployé.")
        self.assertFalse(result["ok"])
        self.assertIn("bibliotheque", result["error"].lower())
        self.assertEqual(self._projects(), [])
        ok = save("Le correctif de Bibliotheque est déployé.", project=OTHER)
        self.assertTrue(ok["ok"])
        self.assertEqual(self._projects(), [OTHER])

    def test_off_mode_and_global_scope_skip_check(self):
        save = self._tool(self._server("off"), "memory_save")
        self.assertNotIn("warning", save("Le correctif de Bibliotheque est déployé."))

    def test_stage_applies_check_per_fact(self):
        strict = self._server("strict")
        stage = self._tool(strict, "memory_stage")
        result = stage([{"text": "fait neutre"},
                        {"text": "correctif Bibliotheque"}])
        self.assertEqual(result["saved"], 1)
        self.assertFalse(result["results"][1]["ok"])
        self.assertTrue(result["results"][0]["ok"])
        self.assertEqual(self._projects(), [LOCKED])

    def test_memory_projects_lists_default_and_enabled(self):
        projects = self._tool(self._server("warn"), "memory_projects")()
        self.assertEqual(projects["default"], LOCKED)
        entries = {p["project"]: p for p in projects["projects"]}
        self.assertTrue(entries[LOCKED]["default"])
        self.assertEqual(entries[OTHER]["name"], "bibliotheque")
        self.assertEqual(entries[OTHER]["description"], "autre projet")
        self.assertFalse(entries[OTHER]["default"])


if __name__ == "__main__":
    unittest.main()
