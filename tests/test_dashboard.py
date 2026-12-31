"""Tests du registre d'accès et du dashboard (base temporaire uniquement)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from memoire.access import AccessRegistry
from memoire.dashboard import DashboardApp, dispatch, make_server
from memoire.store import MemoryStore

ROOT = Path(__file__).resolve().parent.parent


class AccessRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.reg = AccessRegistry(Path(self.tmp.name) / "access.db")

    def test_projects_and_validation(self):
        snap = self.reg.create_project("alpha", "projet alpha", "#112233")
        self.assertEqual(len(snap["projects"]), 1)
        project = snap["projects"][0]
        self.assertEqual(project["name"], "alpha")
        self.assertEqual(project["color"], "#112233")
        self.assertEqual(project["description"], "projet alpha")
        with self.assertRaises(ValueError):
            self.reg.create_project("ALPHA")
        with self.assertRaises(ValueError):
            self.reg.create_project("")
        with self.assertRaises(ValueError):
            self.reg.create_project("beta", color="red")
        by_default = self.reg.create_project("beta")
        self.assertTrue(by_default["projects"][1]["color"].startswith("#"))
        renamed = self.reg.update_project(project["id"], name="alpha2", description="modifié")
        self.assertEqual(renamed["projects"][0]["name"], "alpha2")
        with self.assertRaises(ValueError):
            self.reg.update_project(project["id"], name="beta")
        with self.assertRaises(ValueError):
            self.reg.update_project("missing", name="x")
        deleted = self.reg.delete_project(project["id"])
        self.assertEqual(len(deleted["projects"]), 1)
        with self.assertRaises(ValueError):
            self.reg.delete_project(project["id"])

    def test_groups_members_and_grants(self):
        snap = self.reg.create_project("alpha")
        project_id = snap["projects"][0]["id"]
        snap = self.reg.create_group("clinique", "soignants")
        group_id = snap["groups"][0]["id"]
        with self.assertRaises(ValueError):
            self.reg.create_group("CLINIQUE")
        snap = self.reg.add_member(group_id, "alice")
        self.reg.add_member(group_id, "alice")
        snap = self.reg.add_member(group_id, "bob")
        self.assertEqual(snap["groups"][0]["members"], ["alice", "bob"])
        self.assertEqual(snap["groups"][0]["member_count"], 2)
        snap = self.reg.remove_member(group_id, "alice")
        self.assertEqual(snap["groups"][0]["members"], ["bob"])
        with self.assertRaises(ValueError):
            self.reg.remove_member("missing", "bob")
        snap = self.reg.set_grant(group_id, project_id, "read")
        self.assertEqual(snap["groups"][0]["grants"], {project_id: "read"})
        snap = self.reg.set_grant(group_id, project_id, "admin")
        self.assertEqual(snap["groups"][0]["grants"][project_id], "admin")
        self.assertEqual(self.reg.group_project_names(group_id), {"alpha": "admin"})
        with self.assertRaises(ValueError):
            self.reg.set_grant(group_id, project_id, "root")
        with self.assertRaises(ValueError):
            self.reg.set_grant(group_id, "nope", "read")
        with self.assertRaises(ValueError):
            self.reg.add_member(group_id, "  ")
        snap = self.reg.delete_group(group_id)
        self.assertEqual(snap["groups"], [])
        self.assertEqual(snap["grants"], [])
        with self.assertRaises(ValueError):
            self.reg.group_project_names(group_id)


class DashboardAppTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.memo_db = Path(self.tmp.name) / "memo.db"
        store = MemoryStore(str(self.memo_db), default_project="alpha")
        store.save("Décision RGPD pour alpha", kind="decision", tags=["rgpd", "audit"],
                   project="alpha", summary="RGPD")
        store.save("Note privée beta", kind="note", project="beta", tags=["beta"])
        store.save("Règle globale", scope="global", kind="convention")
        store.save("Entrée alpha expirée", project="alpha", ttl_days=1)
        self.app = DashboardApp(self.memo_db, Path(self.tmp.name) / "access.db")

    def test_overview_and_entries(self):
        overview = self.app.overview()
        self.assertEqual(overview["stats"]["entries_active"], 4)
        names = {p["project"]: p["count"] for p in overview["memory_projects"]}
        self.assertEqual(names["alpha"], 2)
        self.assertEqual(names["beta"], 1)
        self.assertEqual(overview["access"]["projects"], [])
        all_entries = self.app.entries()
        self.assertEqual(all_entries["count"], 4)
        alpha = self.app.entries(project="alpha")
        self.assertEqual(alpha["count"], 2)
        search = self.app.entries(q="rgpd")
        self.assertEqual(search["count"], 1)
        self.assertEqual(search["entries"][0]["project"], "alpha")
        self.assertTrue(search["entries"][0]["truncated"] is False)
        kinds = self.app.entries(kind="note")
        self.assertEqual(kinds["count"], 2)
        detail = self.app.entry_detail(search["entries"][0]["ref"])
        self.assertEqual(detail["content"], "Décision RGPD pour alpha")
        self.assertIsNone(self.app.entry_detail("99999"))

    def test_group_visibility_preview(self):
        snap = self.app.access.create_project("alpha")
        project_id = snap["projects"][0]["id"]
        snap = self.app.access.create_group("clinique")
        group_id = snap["groups"][0]["id"]
        no_grant = self.app.entries(group=group_id)
        # Seules les entrées globales sont visibles sans autorisation.
        self.assertEqual({e["project"] for e in no_grant["entries"]}, {""})
        self.app.access.set_grant(group_id, project_id, "read")
        visible = self.app.entries(group=group_id)
        self.assertEqual({e["project"] for e in visible["entries"]}, {"alpha", ""})
        perms = {e["project"]: e["permission"] for e in visible["entries"]}
        self.assertEqual(perms["alpha"], "read")
        self.assertEqual(perms[""], "read")
        self.app.access.set_grant(group_id, project_id, "none")
        hidden = self.app.entries(group=group_id)
        self.assertEqual({e["project"] for e in hidden["entries"]}, {""})
        with self.assertRaises(ValueError):
            self.app.entries(group="missing")

    def test_dispatch_routes(self):
        status, data = dispatch(self.app, "GET", "/api/overview", {})
        self.assertEqual(status, 200)
        self.assertIn("stats", data)
        status, data = dispatch(self.app, "GET", "/api/entries",
                                {"project": ["alpha"], "q": ["rgpd"]})
        self.assertEqual(status, 200)
        self.assertEqual(data["count"], 1)
        status, project_snap = dispatch(self.app, "POST", "/api/projects", {},
                                        {"name": "alpha", "description": "d"})
        self.assertEqual(status, 200)
        project_id = project_snap["projects"][0]["id"]
        status, _ = dispatch(self.app, "POST", "/api/projects", {}, {"name": "ALPHA"})
        self.assertEqual(status, 400)
        status, group_snap = dispatch(self.app, "POST", "/api/groups", {}, {"name": "g1"})
        self.assertEqual(status, 200)
        group_id = group_snap["groups"][0]["id"]
        status, member_snap = dispatch(self.app, "POST", f"/api/groups/{group_id}/members", {},
                                       {"member": "alice"})
        self.assertEqual(status, 200)
        self.assertEqual(member_snap["groups"][0]["members"], ["alice"])
        status, grant_snap = dispatch(self.app, "POST", "/api/grants", {},
                                      {"group_id": group_id, "project_id": project_id,
                                       "permission": "write"})
        self.assertEqual(status, 200)
        self.assertEqual(grant_snap["groups"][0]["grants"][project_id], "write")
        status, _ = dispatch(self.app, "DELETE",
                             f"/api/groups/{group_id}/members/alice", {})
        self.assertEqual(status, 200)
        status, _ = dispatch(self.app, "PATCH", f"/api/projects/{project_id}", {},
                             {"description": "maj"})
        self.assertEqual(status, 200)
        status, _ = dispatch(self.app, "GET", "/api/nope", {})
        self.assertEqual(status, 404)
        status, _ = dispatch(self.app, "GET", f"/api/entries/{'M-999999'}", {})
        self.assertEqual(status, 404)

    def test_http_server_local_only(self):
        with self.assertRaises(ValueError):
            make_server(self.app, "0.0.0.0", 0)
        server = make_server(self.app, "127.0.0.1", 0)
        host, port = server.server_address[:2]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join(3)))
        with urllib.request.urlopen(f"http://{host}:{port}/", timeout=5) as resp:
            body = resp.read().decode("utf-8")
            self.assertIn("Mémoire partagée", body)
        with urllib.request.urlopen(f"http://{host}:{port}/api/overview", timeout=5) as resp:
            data = json.loads(resp.read())
            self.assertIn("stats", data)
        request = urllib.request.Request(
            f"http://{host}:{port}/api/projects",
            data=json.dumps({"name": "http-project"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(request, timeout=5) as resp:
            created = json.loads(resp.read())
            self.assertEqual(created["projects"][0]["name"], "http-project")
        bad = urllib.request.Request(
            f"http://{host}:{port}/api/projects",
            data=json.dumps({"name": "http-project"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        with self.assertRaises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(bad, timeout=5)
        self.assertEqual(err.exception.code, 400)


class DashboardAutostartTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.memo = Path(self.tmp.name) / "memo.db"
        store = MemoryStore(str(self.memo), default_project="alpha")
        store.save("Fait de test", project="alpha")

    @staticmethod
    def _free_port():
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    def test_open_browser_respects_environment(self):
        from memoire import dashboard
        with mock.patch.dict(os.environ, {"MEMOIRE_DASHBOARD_NO_BROWSER": "1", "DISPLAY": ":0"}):
            self.assertFalse(dashboard.open_browser("http://127.0.0.1:8787/"))
        with mock.patch.dict(os.environ, {"MEMOIRE_DASHBOARD_NO_BROWSER": "0",
                                          "DISPLAY": "", "WAYLAND_DISPLAY": ""}):
            self.assertFalse(dashboard.open_browser("http://127.0.0.1:8787/"))

    def test_background_start_and_existing_instance(self):
        port = self._free_port()
        code = (
            "import json, urllib.request\n"
            "from memoire.dashboard import start_dashboard_background\n"
            f"url, state = start_dashboard_background({str(self.memo)!r}, {str(Path(self.tmp.name) / 'access.db')!r}, "
            f"None, '127.0.0.1', {port}, open_in_browser=False)\n"
            "with urllib.request.urlopen(url + 'api/overview', timeout=3) as r:\n"
            "    data = json.loads(r.read())\n"
            "print(state, 'stats' in data)\n"
            f"url2, state2 = start_dashboard_background({str(self.memo)!r}, {str(Path(self.tmp.name) / 'access.db')!r}, "
            f"None, '127.0.0.1', {port}, open_in_browser=False)\n"
            "print(state2)\n"
        )
        result = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT),
                                env=dict(os.environ, MEMOIRE_DASHBOARD_NO_BROWSER="1"),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip().splitlines(), ["started True", "existing"])

    def test_mcp_main_starts_dashboard_by_default(self):
        import mcp_server
        with mock.patch.dict(os.environ, {"MEMOIRE_NO_DASHBOARD": "0"}), \
             mock.patch("memoire.dashboard.start_dashboard_background",
                        return_value=("http://127.0.0.1:8787/", "started")) as start, \
             mock.patch.object(mcp_server.FastMCP, "run") as run:
            self.assertEqual(mcp_server.main(["--db", str(self.memo), "--project", "p"]), 0)
            start.assert_called_once()
            kwargs = start.call_args.kwargs
            self.assertEqual(kwargs.get("db_path"), str(self.memo))
            self.assertEqual(kwargs.get("host"), "127.0.0.1")
            self.assertEqual(kwargs.get("port"), 8787)
            self.assertFalse(kwargs.get("open_in_browser"))
            run.assert_called_once_with(transport="stdio")
        with mock.patch.dict(os.environ, {"MEMOIRE_NO_DASHBOARD": "0"}), \
             mock.patch("memoire.dashboard.start_dashboard_background",
                        return_value=("http://127.0.0.1:8787/", "started")) as start, \
             mock.patch.object(mcp_server.FastMCP, "run") as run:
            self.assertEqual(mcp_server.main(["--db", str(self.memo), "--project", "p",
                                              "--dashboard-open-browser"]), 0)
            self.assertTrue(start.call_args.kwargs.get("open_in_browser"))
            run.assert_called_once_with(transport="stdio")
        with mock.patch("memoire.dashboard.start_dashboard_background") as start, \
             mock.patch.object(mcp_server.FastMCP, "run") as run:
            self.assertEqual(mcp_server.main(["--db", str(self.memo), "--project", "p",
                                              "--no-dashboard"]), 0)
            start.assert_not_called()
            run.assert_called_once_with(transport="stdio")
        with mock.patch("memoire.dashboard.start_dashboard_background",
                        side_effect=RuntimeError("boom")) as start, \
             mock.patch.object(mcp_server.FastMCP, "run") as run, \
             contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(mcp_server.main(["--db", str(self.memo), "--project", "p",
                                              "--dashboard-port", "9999"]), 0)
            start.assert_called_once()
            self.assertIn("Dashboard non démarré", err.getvalue())
            run.assert_called_once_with(transport="stdio")


if __name__ == "__main__":
    unittest.main()
