import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from memoire.access import AccessRegistry  # noqa: E402


class McpDescriptionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "access.db"
        self.registry = AccessRegistry(self.path)

    def test_activation_stores_description_for_any_project(self):
        # Projet sans mémoire ni entrée de registre : la description est quand même stockée.
        self.registry.set_mcp_project("/projets/nouveau", True, "Facturation client")
        details = self.registry.mcp_project_details()
        self.assertEqual([d["name"] for d in details], ["/projets/nouveau"])
        self.assertEqual(details[0]["description"], "Facturation client")
        self.assertIn("mcp_project_details", self.registry.snapshot())

    def test_activation_without_description_keeps_existing(self):
        self.registry.set_mcp_project("p", True, "Ma description")
        self.registry.set_mcp_project("p", True)
        self.assertEqual(self.registry.mcp_project_details()[0]["description"], "Ma description")

    def test_reactivation_updates_description(self):
        self.registry.set_mcp_project("p", True, "ancienne")
        self.registry.set_mcp_project("p", True, "nouvelle")
        self.assertEqual(self.registry.mcp_project_details()[0]["description"], "nouvelle")
        self.assertEqual(self.registry.mcp_projects(), ["p"])

    def test_description_is_validated(self):
        for bad in ["x" * 301, "ligne\nbreak", "nul\x00", 42]:
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                self.registry.set_mcp_project("p", True, bad)
        self.assertEqual(self.registry.mcp_projects(), [])

    def test_activation_description_reaches_registry_card(self):
        self.registry.set_mcp_project("aichat-fr", True, "fork de aichat")
        projects = {p["name"]: p for p in self.registry.snapshot()["projects"]}
        self.assertIn("aichat-fr", projects)
        self.assertEqual(projects["aichat-fr"]["description"], "fork de aichat")

    def test_registry_description_is_never_overwritten(self):
        self.registry.create_project("beta", "description d'origine")
        self.registry.set_mcp_project("beta", True, "nouvelle")
        projects = {p["name"]: p for p in self.registry.snapshot()["projects"]}
        self.assertEqual(projects["beta"]["description"], "description d'origine")

    def test_disable_removes_project(self):
        self.registry.set_mcp_project("p", True, "d")
        self.registry.set_mcp_project("p", False)
        self.assertEqual(self.registry.mcp_project_details(), [])

    def test_migrates_database_without_description_column(self):
        self.path = Path(self.tmp.name) / "ancien.db"
        con = sqlite3.connect(str(self.path))
        con.execute("CREATE TABLE mcp_projects (name TEXT PRIMARY KEY, enabled_at TEXT NOT NULL)")
        con.execute("INSERT INTO mcp_projects VALUES ('ancien', '2026-01-01T00:00:00Z')")
        con.commit()
        con.close()
        registry = AccessRegistry(self.path)
        details = registry.mcp_project_details()
        self.assertEqual(details[0]["name"], "ancien")
        self.assertEqual(details[0]["description"], "")
        registry.set_mcp_project("ancien", True, "migré")
        self.assertEqual(registry.mcp_project_details()[0]["description"], "migré")


class EnsureProjectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.registry = AccessRegistry(Path(self.tmp.name) / "access.db")

    def test_creates_once_and_is_idempotent(self):
        self.assertTrue(self.registry.ensure_project("/projets/nouveau"))
        self.assertFalse(self.registry.ensure_project("/projets/nouveau"))
        self.assertFalse(self.registry.ensure_project("/PROJETS/NOUVEAU"))
        names = [p["name"] for p in self.registry.snapshot()["projects"]]
        self.assertEqual(names, ["/projets/nouveau"])

    def test_reuses_existing_project_for_path_or_short_name(self):
        self.registry.create_project("/home/datatwix/devellopement/ComputeEverywhere")
        self.assertFalse(self.registry.ensure_project("ComputeEverywhere"))
        # Deux chemins complets différents restent deux projets distincts.
        self.assertTrue(self.registry.ensure_project("/autre/chemin/ComputeEverywhere"))
        self.assertEqual(len(self.registry.snapshot()["projects"]), 2)

    def test_invalid_name_is_skipped_without_error(self):
        self.assertFalse(self.registry.ensure_project("x" * 200))
        self.assertFalse(self.registry.ensure_project("   "))
        self.assertEqual(self.registry.snapshot()["projects"], [])


if __name__ == "__main__":
    unittest.main()
