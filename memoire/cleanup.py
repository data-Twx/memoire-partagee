"""Nettoyage récurrent des mémoires, piloté en jours.

Par défaut, tout est en simulation (aucune écriture) :
- entrées expirées (ttl dépassé) : désactivées (réversible) avec --apply ;
- entrées oubliées (inactives) depuis plus de N jours : supprimées définitivement
  uniquement avec --apply ET --hard, après une sauvegarde SQLite cohérente.

Chaque exécution réelle est journalisée dans le journal d'audit de la base.
"""

from __future__ import annotations

import os
import sqlite3
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .store import MemoryStore, now_utc

MIN_DAYS = 1
MAX_DAYS = 3650
DEFAULT_BACKUP_DIR = Path.home() / ".local" / "share" / "opencode" / "backups_nettoyage"


def _check_days(days: Any, label: str) -> int:
    if type(days) is not int or not MIN_DAYS <= days <= MAX_DAYS:
        raise ValueError(f"{label} doit être un entier entre {MIN_DAYS} et {MAX_DAYS} jours.")
    return days


def _cutoff(days: int, now: str) -> str:
    """Seuil au même format que now_utc() (comparaison textuelle sûre avec updated_at)."""
    moment = datetime.strptime(now[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return (moment - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _backup(store: MemoryStore, backup_dir: Path) -> Path:
    """Sauvegarde SQLite cohérente (API de sauvegarde, WAL inclus), fichier privé."""
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(backup_dir, 0o700)
    except OSError:
        pass
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    target = backup_dir / f"memoire_avant_nettoyage_{stamp}.db"
    src = sqlite3.connect(str(store.db_path))
    dst = sqlite3.connect(str(target))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
    return target


def plan_cleanup(store: MemoryStore, *, forgotten_days: int, expire: bool = True,
                 now: str | None = None) -> dict[str, Any]:
    """Compte les candidats sans rien modifier."""
    forgotten_days = _check_days(forgotten_days, "forgotten_days")
    now = now or now_utc()
    cutoff = _cutoff(forgotten_days, now)
    expired_ids: list[int] = []
    forgotten_ids: list[int] = []
    with store._tx(readonly=True) as con:
        rows = con.execute("SELECT * FROM entries").fetchall()
        for row in rows:
            rec = store._row_to_record(row)
            if row["active"] == 1 and expire and store._is_expired(rec, now):
                expired_ids.append(row["id"])
            elif row["active"] == 0 and (row["updated_at"] or "") < cutoff:
                forgotten_ids.append(row["id"])
    return {"now": now, "forgotten_days": forgotten_days, "cutoff": cutoff,
            "expired_ids": expired_ids, "forgotten_ids": forgotten_ids}


def run_cleanup(store: MemoryStore, *, forgotten_days: int, expire: bool = True, apply: bool = False,
                hard: bool = False, backup_dir: str | Path | None = None,
                now: str | None = None) -> dict[str, Any]:
    """Simulation par défaut. Avec apply : sauvegarde puis application. hard exige apply."""
    if hard and not apply:
        raise ValueError("--hard exige --apply.")
    plan = plan_cleanup(store, forgotten_days=forgotten_days, expire=expire, now=now)
    result = {"dry_run": not apply, "hard": bool(hard), "expired": len(plan["expired_ids"]),
              "forgotten": len(plan["forgotten_ids"]), "cutoff": plan["cutoff"],
              "deactivated": 0, "deleted": 0, "backup": None}
    if not apply:
        return result
    if backup_dir is None:
        raise ValueError("Une sauvegarde préalable est obligatoire avant --apply.")
    result["backup"] = str(_backup(store, Path(backup_dir).expanduser()))
    with store._tx() as con:
        con.execute("BEGIN IMMEDIATE")
        for eid in plan["expired_ids"]:
            con.execute("UPDATE entries SET active = 0, updated_at = ? WHERE id = ? AND active = 1",
                        (now_utc(), eid))
            store._audit(con, "cleanup", "expired-deactivated", eid, None)
        result["deactivated"] = len(plan["expired_ids"])
        if hard:
            for eid in plan["forgotten_ids"]:
                con.execute("DELETE FROM entries WHERE id = ? AND active = 0", (eid,))
                store._audit(con, "cleanup", "forgotten-hard-deleted", eid, None)
            result["deleted"] = len(plan["forgotten_ids"])
    return result
