"""Dashboard local de visualisation de la mémoire partagée et du registre d'accès.

Lecture seule de la base des mémoires ; projets, groupes et autorisations sont
stockés dans une base dédiée (voir memoire/access.py). Écoute en boucle locale
uniquement : aucune authentification réseau n'est fournie.
"""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import unicodedata
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from memoire import __version__
from memoire.access import PERMISSIONS, AccessRegistry
from memoire.store import DEFAULT_DB_PATH, MemoryStore, now_utc

PREVIEW_CHARS = 420
MAX_LIMIT = 200
STATIC_FILE = Path(__file__).with_name("dashboard.html")


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode().lower()


def _clip(text: str, limit: int = PREVIEW_CHARS) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit].rstrip() + "…", True


class DashboardApp:
    """Logique du dashboard, testable sans réseau."""

    def __init__(self, db_path: str | Path | None = None,
                 access_db_path: str | Path | None = None, encryption_key: bytes | None = None):
        self._db_path = db_path if db_path is not None else DEFAULT_DB_PATH
        self._encryption_key = encryption_key
        self.store = MemoryStore(self._db_path, read_only=True, encryption_key=encryption_key)
        self.access = AccessRegistry(access_db_path)
        self._lock = __import__("threading").Lock()

    # ------------------------------------------------------------------ nettoyage à la demande
    def cleanup(self, forgotten_days: Any, expire: Any = True, apply: Any = False,
                hard: Any = False, confirm_hard: Any = False) -> dict:
        """Simulation par défaut. apply : désactive les expirées après sauvegarde.
        hard : supprime définitivement les oubliées, seulement avec apply, confirm_hard et sauvegarde."""
        for flag, label in ((expire, "expire"), (apply, "apply"), (hard, "hard"), (confirm_hard, "confirm_hard")):
            if type(flag) is not bool:
                raise ValueError(f"Indicateur invalide : {label}.")
        if hard and not (apply and confirm_hard):
            raise ValueError("Suppression définitive refusée : confirmation explicite requise.")
        from memoire.cleanup import DEFAULT_BACKUP_DIR, run_cleanup
        writable = MemoryStore(self._db_path, encryption_key=self._encryption_key)
        with self._lock:
            return run_cleanup(writable, forgotten_days=forgotten_days, expire=expire, apply=apply,
                               hard=hard, backup_dir=DEFAULT_BACKUP_DIR)

    def audit(self, limit: Any = 100) -> list[dict]:
        """Journal local : actions, résultats et identifiants uniquement (jamais le contenu des mémoires)."""
        if type(limit) is str and limit.isdecimal():
            limit = int(limit)
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("Limite de journal invalide (1 à 500).")
        with self._lock:
            return self.store.audit_recent(limit=limit)

    # ------------------------------------------------------------------ lecture mémoire
    def _active_records(self) -> list[dict]:
        with self._lock:
            with self.store._tx(readonly=True) as con:
                rows = con.execute(
                    "SELECT * FROM entries WHERE active = 1 ORDER BY updated_at DESC, id DESC"
                ).fetchall()
            return [self.store._row_to_record(row) for row in rows]

    def _stats(self) -> dict:
        with self._lock:
            with self.store._tx(readonly=True) as con:
                total = con.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
                rows = con.execute(
                    "SELECT payload, scope, project, active FROM entries WHERE active = 1"
                ).fetchall()
        by_scope: dict[str, int] = {}
        by_project: dict[str, int] = {}
        by_kind: dict[str, int] = {}
        payload_bytes = 0
        for row in rows:
            payload_bytes += len(row["payload"] or b"")
            scope = row["scope"]
            by_scope[scope] = by_scope.get(scope, 0) + 1
            key = row["project"] or "(global)"
            by_project[key] = by_project.get(key, 0) + 1
        for rec in self._active_records():
            by_kind[rec["kind"]] = by_kind.get(rec["kind"], 0) + 1
        try:
            db_size = self.store.db_path.stat().st_size
            for suffix in ("-wal", "-shm"):
                extra = Path(str(self.store.db_path) + suffix)
                if extra.exists():
                    db_size += extra.stat().st_size
        except OSError:
            db_size = 0
        return {
            "entries_active": len(rows), "entries_total": total,
            "payload_bytes": payload_bytes, "db_size_bytes": db_size,
            "by_scope": by_scope, "by_kind": by_kind, "by_project": by_project,
        }

    def overview(self) -> dict:
        stats = self._stats()
        records = self._active_records()
        project_counts: dict[str, int] = {}
        for rec in records:
            if rec["project"]:
                project_counts[rec["project"]] = project_counts.get(rec["project"], 0) + 1
        memory_projects = [
            {"project": name, "count": count}
            for name, count in sorted(project_counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
        ]
        recent = [self._preview(rec) for rec in records[:6]]
        return {
            "version": __version__,
            "stats": stats,
            "memory_projects": memory_projects,
            "recent": recent,
            "access": self.access.snapshot(),
        }

    @staticmethod
    def _preview(rec: dict, permission: str | None = None) -> dict:
        body, truncated = _clip(rec.get("content", ""))
        out = {
            "id": rec["id"], "ref": rec["ref"], "project": rec["project"],
            "scope": rec["scope"], "kind": rec["kind"], "summary": rec["summary"],
            "tags": rec["tags"], "importance": rec["importance"],
            "key": rec.get("key", ""), "pinned": rec.get("pinned", False),
            "expires_at": rec.get("expires_at", ""), "true_since": rec.get("true_since", ""),
            "created_at": rec.get("created_at", ""), "updated_at": rec.get("updated_at", ""),
            "content": body, "truncated": truncated, "history_count": rec.get("history_count", 0),
        }
        if permission is not None:
            out["permission"] = permission
        return out

    def entries(self, group: str = "", project: str = "", kind: str = "", q: str = "",
                limit: int = 100) -> dict:
        try:
            limit = max(1, min(int(limit or 100), MAX_LIMIT))
        except (TypeError, ValueError):
            limit = 100
        allowed: dict[str, str] | None = None
        if group:
            allowed = self.access.group_project_names(group)
        records = self._active_records()
        needle = _fold((q or "").strip())
        out = []
        now = now_utc()
        for rec in records:
            if rec.get("expires_at") and rec["expires_at"] <= now:
                continue
            permission = None
            if allowed is not None:
                if rec["scope"] == "global":
                    permission = "read"
                elif rec["project"] in allowed:
                    permission = allowed[rec["project"]]
                else:
                    continue
            if project and rec["project"] != project:
                continue
            if kind and rec["kind"] != kind:
                continue
            if needle:
                haystack = " ".join([
                    rec.get("content", ""), rec.get("summary", ""), " ".join(rec.get("tags", [])),
                    rec.get("key", ""),
                ])
                if needle not in _fold(haystack):
                    continue
            out.append(self._preview(rec, permission))
            if len(out) >= limit:
                break
        return {"count": len(out), "entries": out}

    def entry_detail(self, entry_id: str) -> dict | None:
        eid = self.store._normalize_id(entry_id)
        with self._lock:
            with self.store._tx(readonly=True) as con:
                row = con.execute(
                    "SELECT * FROM entries WHERE id = ? AND active = 1", (eid,)
                ).fetchone()
        if row is None:
            return None
        rec = self.store._row_to_record(row)
        rec.pop("use_count", None)
        return rec

    # ------------------------------------------------------------------ mutations d'accès
    def _snapshot(self) -> dict:
        return {"ok": True, "access": self.access.snapshot()}


def dispatch(app: DashboardApp, method: str, path: str, query: dict, body: dict | None = None):
    """Route l'API ; renvoie (statut_http, objet JSON)."""
    body = body or {}
    parts = [unquote(p) for p in path.strip("/").split("/") if p]
    try:
        if method == "GET" and path == "/api/overview":
            return 200, app.overview()
        if method == "GET" and path == "/api/access":
            return 200, app.access.snapshot()
        if method == "GET" and path == "/api/entries":
            q = query.get("q", [""])[0]
            return 200, app.entries(
                group=query.get("group", [""])[0],
                project=query.get("project", [""])[0],
                kind=query.get("kind", [""])[0],
                q=q, limit=query.get("limit", ["100"])[0],
            )
        if method == "GET" and len(parts) == 3 and parts[:2] == ["api", "entries"]:
            detail = app.entry_detail(parts[2])
            if detail is None:
                return 404, {"error": "Entrée introuvable."}
            return 200, {"found": True, "entry": detail}
        if method == "GET" and path == "/api/audit":
            return 200, app.audit(query.get("limit", ["100"])[0])
        if method == "POST" and path == "/api/cleanup":
            return 200, app.cleanup(body.get("forgotten_days"), body.get("expire", True),
                                    body.get("apply", False), body.get("hard", False),
                                    body.get("confirm_hard", False))
        if method == "POST" and path == "/api/mcp-projects":
            return 200, app.access.set_mcp_project(body.get("project"), body.get("enabled"),
                                                   body.get("description"))
        if method == "POST" and path == "/api/projects":
            return 200, app.access.create_project(body.get("name"), body.get("description", ""),
                                                  body.get("color", ""))
        if method == "PATCH" and len(parts) == 3 and parts[:2] == ["api", "projects"]:
            return 200, app.access.update_project(parts[2], body.get("name"),
                                                  body.get("description"), body.get("color"))
        if method == "DELETE" and len(parts) == 3 and parts[:2] == ["api", "projects"]:
            return 200, app.access.delete_project(parts[2])
        if method == "POST" and path == "/api/groups":
            return 200, app.access.create_group(body.get("name"), body.get("description", ""))
        if method == "PATCH" and len(parts) == 3 and parts[:2] == ["api", "groups"]:
            return 200, app.access.update_group(parts[2], body.get("name"), body.get("description"))
        if method == "DELETE" and len(parts) == 3 and parts[:2] == ["api", "groups"]:
            return 200, app.access.delete_group(parts[2])
        if method == "POST" and len(parts) == 4 and parts[:2] == ["api", "groups"] and parts[3] == "members":
            return 200, app.access.add_member(parts[2], body.get("member"))
        if method == "DELETE" and len(parts) == 5 and parts[:2] == ["api", "groups"] and parts[3] == "members":
            return 200, app.access.remove_member(parts[2], parts[4])
        if method == "POST" and path == "/api/grants":
            return 200, app.access.set_grant(body.get("group_id"), body.get("project_id"),
                                             body.get("permission"))
        return 404, {"error": "Route inconnue."}
    except ValueError as exc:
        return 400, {"error": str(exc)}


class _Handler(BaseHTTPRequestHandler):
    app: DashboardApp = None  # type: ignore[assignment]
    server_version = f"MemoireDashboard/{__version__}"

    def log_message(self, format, *args):  # noqa: A002 - signature standard
        return

    def _json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _html(self) -> None:
        try:
            data = STATIC_FILE.read_bytes()
        except OSError:
            self._json(500, {"error": "Interface indisponible."})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ValueError("Longueur invalide.")
        if length > 1_000_000:
            raise ValueError("Corps trop volumineux.")
        raw = self.rfile.read(length) if length > 0 else b""
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Objet JSON attendu.")
        return data

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        if method == "GET" and parsed.path in ("/", "/index.html"):
            self._html()
            return
        if method == "GET" and parsed.path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        try:
            body = self._read_body() if method in ("POST", "PATCH", "PUT") else None
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            self._json(400, {"error": str(exc) or "JSON invalide."})
            return
        status, payload = dispatch(self.app, method, parsed.path,
                                   parse_qs(parsed.query), body)
        self._json(status, payload)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_DELETE(self):
        self._dispatch("DELETE")


def _validate_host(host: str) -> None:
    try:
        if not ipaddress.ip_address(host).is_loopback:
            raise ValueError("Le dashboard n'écoute qu'en boucle locale (127.0.0.1).")
    except ValueError:
        raise ValueError("Hôte invalide : adresse IP de boucle locale requise.") from None


def make_server(app: DashboardApp, host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    _validate_host(host)

    class Handler(_Handler):
        pass

    Handler.app = app
    return ThreadingHTTPServer((host, port), Handler)


def port_in_use(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=0.25):
            return True
    except OSError:
        return False


def is_dashboard_alive(host: str, port: int) -> bool:
    """Vérifie qu'une instance de notre dashboard répond sur ce port."""
    try:
        with urllib.request.urlopen(f"http://{host}:{int(port)}/api/overview", timeout=0.6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return isinstance(data, dict) and "stats" in data and "access" in data
    except Exception:
        return False


def open_browser(url: str) -> bool:
    """Ouvre le navigateur par défaut si une session graphique locale est disponible."""
    if os.environ.get("MEMOIRE_DASHBOARD_NO_BROWSER") == "1":
        return False
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    try:
        opener = shutil.which("xdg-open")
        if opener:
            subprocess.Popen([opener, url], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        else:
            webbrowser.open(url)
        return True
    except Exception:
        return False


def start_dashboard_background(db_path=None, access_db_path=None, encryption_key=None,
                               host: str = "127.0.0.1", port: int = 8787,
                               open_in_browser: bool = True) -> tuple[str, str]:
    """Démarre le dashboard dans un thread daemon, ou réutilise l'instance locale existante.

    Retourne (url, état) avec état ∈ {"started", "existing", "foreign"}.
    Un port occupé par un autre service n'est pas écrasé ; l'appelant décide.
    """
    _validate_host(host)
    port = int(port)
    url = f"http://{host}:{port}/"
    if port_in_use(host, port):
        if is_dashboard_alive(host, port):
            if open_in_browser:
                open_browser(url)
            return url, "existing"
        return url, "foreign"
    app = DashboardApp(db_path=db_path if db_path is not None else DEFAULT_DB_PATH,
                       access_db_path=access_db_path, encryption_key=encryption_key)
    server = make_server(app, host=host, port=port)
    thread = threading.Thread(target=server.serve_forever, name="memoire-dashboard", daemon=True)
    thread.start()
    for _ in range(40):
        if port_in_use(host, port):
            break
        time.sleep(0.05)
    if open_in_browser:
        open_browser(url)
    return url, "started"


def serve(app: DashboardApp, host: str = "127.0.0.1", port: int = 8787,
          open_in_browser: bool = False) -> None:
    server = make_server(app, host, port)
    bound_host, bound_port = server.server_address[:2]
    url = f"http://{bound_host}:{bound_port}/"
    print(f"Dashboard : {url}  (lecture seule de la mémoire)")
    if open_in_browser:
        open_browser(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
