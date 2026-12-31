"""Registre local d'accès du dashboard : projets, groupes, membres et permissions.

Ce registre est stocké dans une base SQLite séparée de la base des mémoires.
Il ne modifie pas le schéma de la mémoire et ne constitue pas une authentification :
il décrit une politique de visibilité utilisée par le dashboard.
"""
from __future__ import annotations

import os
import re
import secrets
import sqlite3
import unicodedata
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_ACCESS_DB = Path(
    os.environ.get("MEMOIRE_ACCESS_DB")
    or (Path.home() / ".local" / "share" / "opencode" / "memoire_partagee_access.db")
)
PERMISSIONS = ("none", "read", "write", "admin")


def read_mcp_projects(db_path: str | Path | None = None) -> frozenset[str]:
    """Lecture seule des projets activés pour MCP. Ne crée jamais de fichier ; échec = aucun projet."""
    path = Path(db_path).expanduser() if db_path else DEFAULT_ACCESS_DB
    try:
        if not path.is_file():
            return frozenset()
        con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    except (OSError, sqlite3.Error):
        return frozenset()
    try:
        return frozenset(row[0] for row in con.execute("SELECT name FROM mcp_projects"))
    except sqlite3.Error:
        return frozenset()
    finally:
        con.close()
RANK = {"none": 0, "read": 1, "write": 2, "admin": 3}
PALETTE = ("#3f6652", "#c06b4a", "#d6ae57", "#6f7fa0", "#8b6aa8", "#4f8b8c", "#a45a6c")


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _slug(text: str) -> str:
    folded = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", folded).strip("-")[:32] or "item"


def _validate_name(name: Any, what: str, max_len: int = 80) -> str:
    value = (str(name) if name is not None else "").strip()
    if not value:
        raise ValueError(f"Nom de {what} requis.")
    if len(value) > max_len:
        raise ValueError(f"Nom de {what} trop long ({max_len} caractères max).")
    if any(ord(ch) < 32 for ch in value):
        raise ValueError(f"Nom de {what} invalide.")
    return value


def _validate_color(color: Any) -> str:
    value = (str(color) if color is not None else "").strip()
    if not value:
        return ""
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", value):
        raise ValueError("Couleur invalide (format attendu : #rrggbb).")
    return value.lower()


class AccessRegistry:
    """Projets, groupes, membres et autorisations (base SQLite dédiée)."""

    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_ACCESS_DB
        self.db_path = self.db_path.resolve()
        parent = self.db_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=10)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout=5000")
        return con

    @contextmanager
    def _tx(self):
        con = self._connect()
        try:
            yield con
            con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def _init_db(self) -> None:
        with self._tx() as con:
            con.executescript("""
                CREATE TABLE IF NOT EXISTS projects (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL DEFAULT '',
                    color TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS groups (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    description TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS members (
                    group_id TEXT NOT NULL,
                    member TEXT NOT NULL,
                    PRIMARY KEY (group_id, member)
                );
                CREATE TABLE IF NOT EXISTS grants (
                    group_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    permission TEXT NOT NULL CHECK(permission IN ('read','write','admin')),
                    PRIMARY KEY (group_id, project_id)
                );
                CREATE TABLE IF NOT EXISTS mcp_projects (
                    name TEXT PRIMARY KEY,
                    enabled_at TEXT NOT NULL
                );
            """)
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    # ------------------------------------------------------------------ list
    def snapshot(self) -> dict[str, Any]:
        with self._tx() as con:
            projects = [dict(r) for r in con.execute(
                "SELECT id, name, description, color, created_at FROM projects ORDER BY lower(name)"
            ).fetchall()]
            groups = [dict(r) for r in con.execute(
                "SELECT id, name, description, created_at FROM groups ORDER BY lower(name)"
            ).fetchall()]
            members: dict[str, list[str]] = {g["id"]: [] for g in groups}
            for row in con.execute("SELECT group_id, member FROM members ORDER BY lower(member)"):
                members.setdefault(row["group_id"], []).append(row["member"])
            grants = [dict(r) for r in con.execute(
                "SELECT group_id, project_id, permission FROM grants"
            ).fetchall()]
        for group in groups:
            group["members"] = members.get(group["id"], [])
            group["grants"] = {
                g["project_id"]: g["permission"]
                for g in grants if g["group_id"] == group["id"]
            }
            group["member_count"] = len(group["members"])
        return {"projects": projects, "groups": groups, "grants": grants,
                "mcp_projects": self.mcp_projects()}

    # ------------------------------------------------------------------ projects
    def _project_row(self, con: sqlite3.Connection, project_id: str) -> sqlite3.Row | None:
        return con.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()

    def mcp_projects(self) -> list[str]:
        """Projets (noms exacts des mémoires) que le serveur MCP peut utiliser en plus de son projet verrouillé."""
        with self._tx() as con:
            return [row[0] for row in con.execute("SELECT name FROM mcp_projects ORDER BY name")]

    def set_mcp_project(self, name: Any, enabled: Any) -> dict[str, Any]:
        """Active ou désactive un projet pour le serveur MCP. Effet immédiat, sans redémarrage."""
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 512:
            raise ValueError("Nom de projet MCP invalide.")
        if type(enabled) is not bool:
            raise ValueError("Indicateur invalide.")
        name = name.strip()
        with self._tx() as con:
            if enabled:
                con.execute("INSERT OR REPLACE INTO mcp_projects(name, enabled_at) VALUES (?,?)",
                            (name, now_utc()))
            else:
                con.execute("DELETE FROM mcp_projects WHERE name = ?", (name,))
        return {"mcp_projects": self.mcp_projects()}

    def create_project(self, name: Any, description: Any = "", color: Any = "") -> dict[str, Any]:
        name = _validate_name(name, "projet")
        description = (str(description) if description is not None else "").strip()[:300]
        color = _validate_color(color)
        with self._tx() as con:
            if con.execute("SELECT 1 FROM projects WHERE lower(name) = lower(?)", (name,)).fetchone():
                raise ValueError(f"Un projet nommé « {name} » existe déjà.")
            if not color:
                count = con.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
                color = PALETTE[count % len(PALETTE)]
            project_id = f"p_{_slug(name)}_{secrets.token_hex(3)}"
            con.execute(
                "INSERT INTO projects(id, name, description, color, created_at) VALUES (?,?,?,?,?)",
                (project_id, name, description, color, now_utc()),
            )
        return self.snapshot()

    def update_project(self, project_id: str, name: Any = None, description: Any = None,
                       color: Any = None) -> dict[str, Any]:
        with self._tx() as con:
            row = self._project_row(con, project_id)
            if row is None:
                raise ValueError("Projet introuvable.")
            new_name = row["name"] if name is None else _validate_name(name, "projet")
            new_desc = row["description"] if description is None else (str(description) or "").strip()[:300]
            new_color = row["color"] if color is None else _validate_color(color)
            if con.execute("SELECT 1 FROM projects WHERE lower(name) = lower(?) AND id <> ?",
                           (new_name, project_id)).fetchone():
                raise ValueError(f"Un projet nommé « {new_name} » existe déjà.")
            con.execute("UPDATE projects SET name = ?, description = ?, color = ? WHERE id = ?",
                        (new_name, new_desc, new_color, project_id))
        return self.snapshot()

    def delete_project(self, project_id: str) -> dict[str, Any]:
        with self._tx() as con:
            if not self._project_row(con, project_id):
                raise ValueError("Projet introuvable.")
            con.execute("DELETE FROM grants WHERE project_id = ?", (project_id,))
            con.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        return self.snapshot()

    # ------------------------------------------------------------------ groups
    def create_group(self, name: Any, description: Any = "") -> dict[str, Any]:
        name = _validate_name(name, "groupe")
        description = (str(description) if description is not None else "").strip()[:300]
        with self._tx() as con:
            if con.execute("SELECT 1 FROM groups WHERE lower(name) = lower(?)", (name,)).fetchone():
                raise ValueError(f"Un groupe nommé « {name} » existe déjà.")
            group_id = f"g_{_slug(name)}_{secrets.token_hex(3)}"
            con.execute("INSERT INTO groups(id, name, description, created_at) VALUES (?,?,?,?)",
                        (group_id, name, description, now_utc()))
        return self.snapshot()

    def update_group(self, group_id: str, name: Any = None, description: Any = None) -> dict[str, Any]:
        with self._tx() as con:
            row = con.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
            if row is None:
                raise ValueError("Groupe introuvable.")
            new_name = row["name"] if name is None else _validate_name(name, "groupe")
            new_desc = row["description"] if description is None else (str(description) or "").strip()[:300]
            if con.execute("SELECT 1 FROM groups WHERE lower(name) = lower(?) AND id <> ?",
                           (new_name, group_id)).fetchone():
                raise ValueError(f"Un groupe nommé « {new_name} » existe déjà.")
            con.execute("UPDATE groups SET name = ?, description = ? WHERE id = ?",
                        (new_name, new_desc, group_id))
        return self.snapshot()

    def delete_group(self, group_id: str) -> dict[str, Any]:
        with self._tx() as con:
            if not con.execute("SELECT 1 FROM groups WHERE id = ?", (group_id,)).fetchone():
                raise ValueError("Groupe introuvable.")
            con.execute("DELETE FROM members WHERE group_id = ?", (group_id,))
            con.execute("DELETE FROM grants WHERE group_id = ?", (group_id,))
            con.execute("DELETE FROM groups WHERE id = ?", (group_id,))
        return self.snapshot()

    def add_member(self, group_id: str, member: Any) -> dict[str, Any]:
        member = _validate_name(member, "membre", max_len=120)
        with self._tx() as con:
            if not con.execute("SELECT 1 FROM groups WHERE id = ?", (group_id,)).fetchone():
                raise ValueError("Groupe introuvable.")
            con.execute("INSERT OR IGNORE INTO members(group_id, member) VALUES (?,?)",
                        (group_id, member))
        return self.snapshot()

    def remove_member(self, group_id: str, member: str) -> dict[str, Any]:
        with self._tx() as con:
            if not con.execute("SELECT 1 FROM groups WHERE id = ?", (group_id,)).fetchone():
                raise ValueError("Groupe introuvable.")
            con.execute("DELETE FROM members WHERE group_id = ? AND member = ?", (group_id, member))
        return self.snapshot()

    # ------------------------------------------------------------------ grants
    def set_grant(self, group_id: str, project_id: str, permission: Any) -> dict[str, Any]:
        permission = (str(permission) if permission is not None else "none").strip().lower()
        if permission not in PERMISSIONS:
            raise ValueError("Permission invalide (none, read, write ou admin).")
        with self._tx() as con:
            if not con.execute("SELECT 1 FROM groups WHERE id = ?", (group_id,)).fetchone():
                raise ValueError("Groupe introuvable.")
            if not con.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone():
                raise ValueError("Projet introuvable.")
            if permission == "none":
                con.execute("DELETE FROM grants WHERE group_id = ? AND project_id = ?",
                            (group_id, project_id))
            else:
                con.execute(
                    "INSERT INTO grants(group_id, project_id, permission) VALUES (?,?,?) "
                    "ON CONFLICT(group_id, project_id) DO UPDATE SET permission = excluded.permission",
                    (group_id, project_id, permission),
                )
        return self.snapshot()

    def group_project_names(self, group_id: str) -> dict[str, str]:
        """Retourne {project_name: permission} pour les projets autorisés d'un groupe."""
        with self._tx() as con:
            rows = con.execute(
                "SELECT p.name AS name, g.permission AS permission FROM grants g "
                "JOIN projects p ON p.id = g.project_id WHERE g.group_id = ?",
                (group_id,),
            ).fetchall()
            if not con.execute("SELECT 1 FROM groups WHERE id = ?", (group_id,)).fetchone():
                raise ValueError("Groupe introuvable.")
        return {row["name"]: row["permission"] for row in rows}
