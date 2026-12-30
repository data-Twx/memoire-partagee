#!/usr/bin/env python3
"""Dashboard local de la Mémoire partagée (lecture seule de la base des mémoires).

Exemple :
  .venv/bin/python dashboard.py --db ~/.local/share/opencode/memoire_partagee.db
  # puis ouvrir http://127.0.0.1:8787
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from pathlib import Path

from memoire import __version__
from memoire.dashboard import DashboardApp, serve
from memoire.key import read_encryption_key
from memoire.store import DEFAULT_DB_PATH


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dashboard local de visualisation Mémoire partagée.")
    parser.add_argument("--version", action="version", version=f"memoire-partagee {__version__}")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help=f"Base mémoire (défaut : {DEFAULT_DB_PATH})")
    parser.add_argument("--access-db", default=None,
                        help="Base SQLite du registre projets/groupes/accès (défaut : ~/.local/share/opencode/memoire_partagee_access.db)")
    parser.add_argument("--host", default="127.0.0.1", help="Hôte d'écoute (boucle locale uniquement)")
    parser.add_argument("--port", type=int, default=8787, help="Port d'écoute (défaut : 8787)")
    parser.add_argument("--encrypted-key-fd", type=int, default=None,
                        help="Descripteur hérité contenant 32 octets de clé SQLCipher brute")
    args = parser.parse_args(argv)
    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        parser.error("Le dashboard n'écoute qu'en boucle locale (ex. 127.0.0.1).")
    db = Path(args.db).expanduser()
    if not db.is_file():
        parser.error("Base mémoire introuvable : vérifiez --db.")
    try:
        key = read_encryption_key(args.encrypted_key_fd) if args.encrypted_key_fd is not None else None
        app = DashboardApp(db_path=db, access_db_path=args.access_db, encryption_key=key)
    except Exception as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2
    serve(app, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
