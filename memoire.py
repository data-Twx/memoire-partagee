#!/usr/bin/env python3
"""CLI de la mémoire partagée compressée (même base SQLite que le serveur MCP).

Exemples :
  python memoire.py --project /chemin/projet add "Décision : SQLite + compression adaptative" --kind decision --tags archi,stockage
  python memoire.py --project /chemin/projet search "compression stockage"
  python memoire.py --project /chemin/projet context "conventions du projet"
  python memoire.py recent --limit 10
  python memoire.py stats
  python memoire.py --project /chemin/projet forget M-000004
  python memoire.py export > memoire.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from memoire import __version__
from memoire.store import DEFAULT_DB_PATH, KINDS, MemoryStore
from memoire.key import read_encryption_key


def _default_project(cli_value: str | None) -> str:
    if cli_value:
        return cli_value
    env = os.environ.get("MEMOIRE_PROJET", "").strip()
    if env:
        return env
    return os.getcwd()


def _tags(value: str | None) -> list[str]:
    return [t.strip() for t in (value or "").split(",") if t.strip()]


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Clé JSON dupliquée.")
        result[key] = value
    return result


def _print_entry(rec: dict, full: bool = False) -> None:
    extra = []
    if rec.get("summary"):
        extra.append("résumé: " + rec["summary"])
    if rec.get("tags"):
        extra.append("tags: " + ",".join(rec["tags"]))
    print(f"[{rec['ref']}] {rec.get('kind')} · {rec.get('scope')}:{rec.get('project') or 'global'} · maj {rec.get('updated_at','')[:19]}Z" + (" · " + " · ".join(extra) if extra else ""))
    content = rec.get("excerpt") or rec.get("content", "")
    if not full and len(content) > 1200:
        content = content[:1200].rstrip() + "…"
    for line in content.splitlines() or [""]:
        print("    " + line)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mémoire partagée compressée (SQLite + zlib/lzma adaptatif).")
    parser.add_argument("--version", action="version", version=f"memoire-partagee {__version__}")
    parser.add_argument("--db", default=None, help=f"Base SQLite (défaut : {DEFAULT_DB_PATH})")
    parser.add_argument("--project", default=None, help="Projet (défaut : env MEMOIRE_PROJET ou nom du dossier courant)")
    parser.add_argument("--encrypted-key-fd", type=int, default=None,
                        help="Descripteur hérité contenant 32 octets de clé SQLCipher brute")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_add = sub.add_parser("add", help="Ajouter/renforcer une mémoire")
    p_add.add_argument("content")
    p_add.add_argument("--summary", default="")
    p_add.add_argument("--tags", default="")
    p_add.add_argument("--scope", choices=["project", "global"], default="project")
    p_add.add_argument("--kind", choices=list(KINDS), default="note")
    p_add.add_argument("--importance", type=int, default=3)
    p_add.add_argument("--source", default="humain")

    p_search = sub.add_parser("search", help="Rechercher dans la mémoire")
    p_search.add_argument("query")
    p_search.add_argument("--limit", type=int, default=8)
    p_search.add_argument("--tags", default=None)
    p_search.add_argument("--kind", default="")
    p_search.add_argument("--json", action="store_true")

    p_ctx = sub.add_parser("context", help="Bloc markdown compact à injecter dans un prompt")
    p_ctx.add_argument("query", nargs="?", default="")
    p_ctx.add_argument("--limit", type=int, default=8)
    p_ctx.add_argument("--max-chars", type=int, default=4000)

    p_recent = sub.add_parser("recent", help="Dernières mémoires")
    p_recent.add_argument("--limit", type=int, default=10)
    p_recent.add_argument("--json", action="store_true")

    p_stats = sub.add_parser("stats", help="Statistiques de taille et de compression")
    p_stats.add_argument("--compact", action="store_true", help="Lancer VACUUM + checkpoint")
    p_stats.add_argument("--json", action="store_true")

    p_forget = sub.add_parser("forget", help="Oublier une entrée (par ref M-000001 ou id)")
    p_forget.add_argument("entry_id")
    p_forget.add_argument("--hard", action="store_true")

    p_clean = sub.add_parser("cleanup", help="Nettoyage en jours (simulation par défaut ; --apply pour agir)")
    p_clean.add_argument("--forgotten-days", type=int, required=True,
                         help="Entrées oubliées depuis plus de N jours (1 à 3650)")
    p_clean.add_argument("--no-expire", action="store_true", help="Ne pas désactiver les entrées expirées")
    p_clean.add_argument("--apply", action="store_true", help="Appliquer (sauvegarde préalable obligatoire)")
    p_clean.add_argument("--hard", action="store_true",
                         help="Supprimer définitivement les entrées oubliées (exige --apply)")
    p_clean.add_argument("--backup-dir", default=None,
                         help="Dossier privé des sauvegardes avant --apply (ex. ~/.local/share/opencode/backups)")

    p_get = sub.add_parser("get", help="Lire une entrée complète")
    p_get.add_argument("entry_id")

    p_export = sub.add_parser("export", help="Exporter les mémoires visibles en JSON")
    p_export.add_argument("--all", action="store_true", help="Inclure toutes les entrées actives (tous projets/global)")

    p_motd = sub.add_parser("motd", help="Afficher ou remplacer le MOTD (message permanent en tête de memory_context)")
    p_motd.add_argument("--set", dest="text", default=None, help="Nouveau MOTD (chaîne vide = MOTD par défaut)")

    p_audit = sub.add_parser("audit", help="Consulter le journal transactionnel local (administrateur)")
    p_audit.add_argument("--limit", type=int, default=50, help="Nombre maximum d'événements récents (1 à 1000)")
    sub.add_parser("audit-checkpoint", help="Calculer un ancrage à conserver indépendamment")
    p_verify = sub.add_parser("audit-verify", help="Vérifier un ancrage indépendant de confiance")
    p_verify.add_argument("checkpoint", help="Fichier JSON d'ancrage à vérifier")

    args = parser.parse_args(argv)
    if args.encrypted_key_fd is not None and not args.db:
        parser.error("--encrypted-key-fd exige un chemin --db explicite.")
    audit_commands = {"audit", "audit-checkpoint", "audit-verify"}
    if args.cmd in audit_commands and (not args.db or not Path(args.db).expanduser().is_file()):
        parser.error("La consultation d'audit exige un chemin --db explicite vers une base existante.")
    if args.cmd == "audit" and not 1 <= args.limit <= 1000:
        parser.error("audit --limit doit être compris entre 1 et 1000.")
    project = _default_project(args.project)
    try:
        key = read_encryption_key(args.encrypted_key_fd) if args.encrypted_key_fd is not None else None
        store = MemoryStore(args.db or DEFAULT_DB_PATH, default_project=project, encryption_key=key,
                            read_only=args.cmd in audit_commands)
        if args.cmd == "audit":
            print(json.dumps(store.audit_recent(limit=args.limit), ensure_ascii=False, indent=2))
            return 0
        if args.cmd == "audit-checkpoint":
            print(json.dumps(store.audit_checkpoint(), ensure_ascii=False, sort_keys=True))
            return 0
        if args.cmd == "audit-verify":
            try:
                with open(args.checkpoint, "rb") as f:
                    raw = f.read(4097)
                if len(raw) > 4096:
                    raise ValueError()
                checkpoint = json.loads(raw, object_pairs_hook=_unique_json_object)
            except (OSError, ValueError, UnicodeError):
                raise ValueError("Ancrage inaccessible ou JSON invalide.") from None
            valid = store.audit_verify_checkpoint(checkpoint)
            print(json.dumps({"verified": valid}))
            return 0 if valid else 1
        if args.cmd == "add":
            rec = store.save(args.content, summary=args.summary, tags=_tags(args.tags), scope=args.scope,
                             project=project if args.scope == "project" else None, source=args.source,
                             kind=args.kind, importance=args.importance)
            print(("Entrée renforcée/dédupliquée" if rec.get("deduplicated") else "Entrée enregistrée") + f" : {rec['ref']}")
            if rec.get("_storage"):
                st = rec["_storage"]
                print(f"Stockage : {st['payload_bytes']} o ({st['mode']}) au lieu de {st['json_bytes']} o JSON")
            _print_entry(rec, full=True)
            return 0
        if args.cmd == "search":
            results = store.search(args.query, project=project, limit=args.limit, tags=_tags(args.tags), kind=args.kind)
            if args.json:
                print(json.dumps(results, ensure_ascii=False, indent=2))
            else:
                print(f"{len(results)} résultat(s) pour {args.query!r} (projet: {project})")
                for r in results:
                    _print_entry(r)
            return 0
        if args.cmd == "context":
            print(store.context(args.query, project=project, limit=args.limit, max_chars=args.max_chars))
            return 0
        if args.cmd == "recent":
            items = store.recent(limit=args.limit, project=project)
            if args.json:
                print(json.dumps(items, ensure_ascii=False, indent=2))
            else:
                print(f"{len(items)} entrée(s) visibles (projet: {project} + global)")
                for r in items:
                    _print_entry(r)
            return 0
        if args.cmd == "stats":
            st = store.compact() if args.compact else store.stats(project=project)
            if args.json:
                print(json.dumps(st, ensure_ascii=False, indent=2))
            else:
                print(f"Base : {st['db_path']} ({st['db_size_bytes']} octets)")
                print(f"Entrées : {st['entries_active']} actives / {st['entries_total']} totales · visibles: {st['entries_visible']}")
                print(f"Payloads : {st['payload_bytes']} o stockés pour {st['json_uncompressed_bytes']} o JSON · ratio {st['compression_ratio']}x")
                print(f"Modes : {st['modes']}")
                print(f"Portées : {st['by_scope']} · Types : {st['by_kind']}")
                print(f"Projets : {st['by_project']}")
                if "integrity" in st:
                    print(f"Intégrité : {st['integrity']}")
            return 0
        if args.cmd == "cleanup":
            from memoire.cleanup import run_cleanup
            res = run_cleanup(store, forgotten_days=args.forgotten_days, expire=not args.no_expire,
                              apply=args.apply, hard=args.hard, backup_dir=args.backup_dir)
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "forget":
            res = store.forget(args.entry_id, project=project, hard=args.hard)
            print(json.dumps(res, ensure_ascii=False))
            return 0 if res.get("forgotten") else 1
        if args.cmd == "get":
            rec = store.get(args.entry_id, project=project)
            if not rec:
                print("Introuvable ou hors périmètre.", file=sys.stderr)
                return 1
            print(json.dumps(rec, ensure_ascii=False, indent=2))
            return 0
        if args.cmd == "export":
            items = store.export_all() if args.all else store.export_entries(project=project)
            print(json.dumps(items, ensure_ascii=False, indent=2))
            return 0
        if args.cmd == "motd":
            print(store.get_motd() if args.text is None else store.set_motd(args.text))
            return 0
    except (ValueError, RuntimeError, PermissionError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
