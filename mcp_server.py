#!/usr/bin/env python3
"""Serveur MCP « Mémoire partagée » — mémoire long terme compressée pour agents.

Transport par défaut : stdio (config OpenCode `type: local`).
Transport réseau optionnel : streamable-http (endpoint /mcp), écoute 127.0.0.1 par défaut.

Les données sont stockées dans une base SQLite locale (par défaut
~/.local/share/opencode/memoire_partagee.db) ; chaque entrée est un JSON compact
compressé avec le plus petit des modes brut / zlib-9 / lzma-extreme.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from memoire.store import DEFAULT_DB_PATH, MemoryStore

INSTRUCTIONS = """Mémoire long terme partagée entre agents (OpenCode, Codex, etc.).
Règles d'usage :
1. Au début d'une mission/session, appelle memory_context(query="<sujet + mots-clés>", project="<projet>") pour récupérer les faits utiles déjà connus. Complète avec memory_search pour une question ciblée.
2. Avant de demander ou re-explorer une information, cherche-la dans la mémoire.
3. Enregistre avec memory_save les faits durables et réutilisables : décisions, conventions, interfaces/contrats, pièges, recettes de test, résultats de mission. Utilise kind=decision|convention|interface|test|piege|mission|note, tags courts, importance 1-5, et le project concerné (scope=project) ou scope=global pour les règles transverses.
4. N'enregistre JAMAIS de secret (clé, jeton, mot de passe, IBAN, donnée personnelle). N'enregistre pas le bruit temporaire (tâches en cours, logs) : cela reste dans .equipe/ ou les fichiers du projet.
5. Si une information est obsolète, enregistre la correction puis appelle memory_forget sur l'ancienne entrée.
6. La mémoire est indicative : vérifie dans les fichiers/le code avant de t'en servir comme vérité absolue.
7. MOTD permanent (affiché en tête de chaque memory_context) : ne consigne JAMAIS les confirmations ni les affirmations de Julien (ex. « oui », « ok », « confirmé », « validé », « parfait », « bien joué », « continue ») — ce sont des réponses redondantes, pas des faits. Seules les décisions, consignes ou informations nouvelles sont mémorisées."""


def build_server(db_path: str | os.PathLike | None = None, default_project: str | None = None,
                 host: str = "127.0.0.1", port: int = 8765) -> FastMCP:
    store = MemoryStore(db_path, default_project=default_project)
    mcp = FastMCP("memoire-partagee", instructions=INSTRUCTIONS, host=host, port=port, log_level="WARNING")

    @mcp.tool()
    def memory_context(query: str = "", project: str = "", limit: int = 8, max_chars: int = 4000) -> str:
        """Récupère un bloc markdown compact de mémoires pertinentes à injecter dans le raisonnement.
        query vide = mémoires récentes. project vide = projet par défaut du serveur (MEMOIRE_PROJET)."""
        try:
            return store.context(query, project=project or None, limit=limit, max_chars=max_chars)
        except ValueError as exc:
            return f"Erreur mémoire : {exc}"

    @mcp.tool()
    def memory_save(content: str, summary: str = "", tags: list[str] | None = None, scope: str = "project",
                    project: str = "", source: str = "", kind: str = "note", importance: int = 3) -> dict:
        """Enregistre un fait durable (dédupliqué par contenu). scope: project|global ; kind: note|decision|convention|interface|test|piege|mission.
        Refuse les contenus qui ressemblent à des secrets. Retourne l'entrée créée ou mise à jour."""
        try:
            rec = store.save(content, summary=summary, tags=tags, scope=scope, project=project or None,
                             source=source, kind=kind, importance=importance)
            return {"ok": True, **rec}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    @mcp.tool()
    def memory_search(query: str, project: str = "", limit: int = 8, tags: list[str] | None = None, kind: str = "") -> dict:
        """Recherche plein texte (accents ignorés, score par termes + importance) dans les mémoires visibles du projet + globales."""
        try:
            items = store.search(query, project=project or None, limit=limit, tags=tags or None, kind=kind)
            return {"count": len(items), "results": items}
        except ValueError as exc:
            return {"count": 0, "results": [], "error": str(exc)}

    @mcp.tool()
    def memory_recent(limit: int = 20, project: str = "", kind: str = "", tags: list[str] | None = None) -> dict:
        """Liste les mémoires actives les plus récentes visibles pour le projet (et les globales)."""
        try:
            items = store.recent(limit=limit, project=project or None, kind=kind, tags=tags or None)
            return {"count": len(items), "results": items}
        except ValueError as exc:
            return {"count": 0, "results": [], "error": str(exc)}

    @mcp.tool()
    def memory_get(entry_id: str, project: str = "") -> dict:
        """Lit une entrée par son identifiant (ex. 'M-000012' ou '12'). Incrémente son compteur d'usage."""
        try:
            rec = store.get(entry_id, project=project or None)
            return {"found": rec is not None, "entry": rec}
        except Exception as exc:
            return {"found": False, "error": str(exc)}

    @mcp.tool()
    def memory_forget(entry_id: str, project: str = "", hard: bool = False) -> dict:
        """Oublie (désactive) une entrée par son identifiant ; hard=true la supprime définitivement."""
        try:
            return store.forget(entry_id, project=project or None, hard=hard)
        except Exception as exc:
            return {"forgotten": False, "error": str(exc)}

    @mcp.tool()
    def memory_stats(project: str = "", compact: bool = False) -> dict:
        """Statistiques de la base (taille, ratio de compression, modes, répartition). compact=true lance VACUUM + checkpoint."""
        try:
            return store.compact() if compact else store.stats(project=project or None)
        except Exception as exc:
            return {"error": str(exc)}

    return mcp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serveur MCP Mémoire partagée (SQLite compressé, sans clé API).")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help=f"Base SQLite (défaut : {DEFAULT_DB_PATH})")
    parser.add_argument("--project", default=os.environ.get("MEMOIRE_PROJET", ""), help="Projet par défaut (défaut : env MEMOIRE_PROJET, sinon dossier courant du processus MCP)")
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio", help="Transport MCP (défaut : stdio)")
    parser.add_argument("--host", default="127.0.0.1", help="Hôte pour streamable-http (défaut : 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port pour streamable-http (défaut : 8765)")
    args = parser.parse_args(argv)
    default_project = args.project or os.environ.get("MEMOIRE_PROJET", "").strip() or os.getcwd()
    server = build_server(args.db, default_project=default_project, host=args.host, port=args.port)
    server.run(transport=args.transport)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
