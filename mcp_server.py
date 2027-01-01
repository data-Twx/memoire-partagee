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
import hashlib
import ipaddress
import json
import os
import secrets
import stat
import sys
import uuid
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from memoire import __version__
from memoire.access import (AccessRegistry, project_mentions, read_mcp_project_details,
                            read_mcp_projects, resolve_project, same_project, short_name)
from memoire.audit import AuditError, AuditLog
from memoire.key import read_encryption_key
from memoire.store import DEFAULT_DB_PATH, MemoryStore

INSTRUCTIONS = """Mémoire long terme partagée entre agents (OpenCode, Codex, etc.).
Règles d'usage :
1. Au début d'une mission/session, appelle memory_context(query="<sujet + mots-clés>", project="<projet>") pour récupérer les faits utiles déjà connus. Complète avec memory_search pour une question ciblée.
2. Avant de demander ou re-explorer une information, cherche-la dans la mémoire.
3. Enregistre avec memory_save les faits durables et réutilisables : décisions, conventions, interfaces/contrats, pièges, recettes de test, résultats de mission. Utilise kind=decision|convention|interface|test|piege|mission|note, tags courts, importance 1-5, et le project concerné (scope=project) ou scope=global pour les règles transverses.
4. N'enregistre JAMAIS de secret (clé, jeton, mot de passe, IBAN, donnée personnelle). N'enregistre pas le bruit temporaire (tâches en cours, logs) : cela reste dans .equipe/ ou les fichiers du projet.
5. Si une information est obsolète, enregistre la correction puis appelle memory_forget sur l'ancienne entrée.
6. La mémoire est indicative : vérifie dans les fichiers/le code avant de t'en servir comme vérité absolue.
7. MOTD permanent (affiché en tête de chaque memory_context) : ne consigne JAMAIS les confirmations ni les affirmations de Julien (ex. « oui », « ok », « confirmé », « validé », « parfait », « bien joué », « continue ») — ce sont des réponses redondantes, pas des faits. Seules les décisions, consignes ou informations nouvelles sont mémorisées.
8. Le serveur est verrouillé sur son projet. Lecture globale, écriture globale administrative et opérations destructives nécessitent chacune les options de lancement appropriées.
9. Pour corriger un fait existant, utilise memory_update(entry_id=...) plutôt que de recréer une entrée (historique conservé). Utilise key pour les faits stables à mettre à jour, pinned pour les faits prioritaires, ttl_days pour une expiration, memory_stage pour enregistrer plusieurs faits d'un coup et memory_related pour explorer les faits liés par tags.
10. project accepte aussi bien le nom court (« ComputeEverywhere ») que le chemin complet, avec le même résultat. project vide = projet par défaut du serveur. Appelle memory_projects pour connaître les projets accessibles ; si le fait concerne un autre projet que le projet par défaut, passe project explicitement, sinon l'entrée est rangée sous le projet par défaut."""

EMPTY_CHECKPOINT = {"version": 1, "count": 0, "max_id": 0,
                    "sha256": hashlib.sha256(b"").hexdigest()}


def _read_trusted_checkpoint(path):
    """Lire l'ancrage sans suivre son dernier composant symbolique.

    Ces bits ne garantissent pas l'indépendance ni la fraîcheur : propriétaire,
    ACL, répertoire et montages restent sous la responsabilité de l'opérateur.
    """
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Clé JSON dupliquée.")
            result[key] = value
        return result

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode)
                    or info.st_mode & 0o022 or info.st_size > 4096):
                raise ValueError("Fichier modifiable par groupe/autres ou invalide.")
            data = b""
            while len(data) <= 4096:
                chunk = os.read(fd, 4097 - len(data))
                if not chunk:
                    break
                data += chunk
            if len(data) > 4096:
                raise ValueError("Fichier trop volumineux.")
            return json.loads(data.decode("utf-8"), object_pairs_hook=unique)
        finally:
            os.close(fd)
    except (OSError, ValueError, UnicodeError, RecursionError):
        raise ValueError("Fichier d'ancrage de confiance inaccessible ou invalide.") from None


def build_server(db_path: str | os.PathLike | None = None, default_project: str | None = None,
                 host: str = "127.0.0.1", port: int = 8765, *,
                  allow_global: bool = False, allow_destructive: bool = False,
                  admin_global_write: bool = False,
                  audit_log: str | os.PathLike | None = None,
                  encryption_key: bytes | None = None, secure_pilot: bool = False,
                  trusted_checkpoint_file: str | os.PathLike | None = None,
                  pilot_bootstrap: bool = False,
                  access_db_path: str | os.PathLike | None = None,
                  project_check: str | None = None) -> FastMCP:
    if secure_pilot:
        raise ValueError(PILOT_UNAVAILABLE)
    elif trusted_checkpoint_file is not None or pilot_bootstrap:
        raise ValueError("Les options d'ancrage pilote exigent secure-pilot.")
    if admin_global_write and not allow_global:
        raise ValueError("L'administration globale exige aussi allow_global.")
    if audit_log is not None:
        db_resolved = Path(db_path or DEFAULT_DB_PATH).expanduser().resolve()
        audit_resolved = Path(audit_log).expanduser().resolve()
        if audit_resolved in {db_resolved, Path(str(db_resolved) + "-wal"),
                              Path(str(db_resolved) + "-shm")}:
            raise ValueError("Le journal doit être distinct de la base et de ses fichiers SQLite.")
        if secure_pilot:
            checkpoint_resolved = Path(trusted_checkpoint_file).expanduser().resolve()
            if audit_resolved == checkpoint_resolved or (
                audit_resolved.exists() and checkpoint_resolved.exists()
                and os.path.samefile(audit_resolved, checkpoint_resolved)
            ):
                raise ValueError("Le journal doit être distinct du fichier d'ancrage.")
    audit = AuditLog(audit_log) if audit_log is not None and not secure_pilot else None

    class AuditedFastMCP(FastMCP):
        def _check_network_allowed(self):
            if secure_pilot:
                raise ValueError("Le profil secure-pilot interdit les transports réseau.")

        def run(self, transport="stdio", mount_path=None):
            if pilot_bootstrap:
                raise ValueError("Le bootstrap ne lance pas de serveur.")
            if secure_pilot and transport != "stdio":
                self._check_network_allowed()
            if mount_path is None:
                return super().run(transport=transport)
            return super().run(transport=transport, mount_path=mount_path)

        async def run_sse_async(self, mount_path=None):
            self._check_network_allowed()
            return await super().run_sse_async(mount_path=mount_path)

        async def run_stdio_async(self):
            if pilot_bootstrap:
                raise ValueError("Le bootstrap ne lance pas de serveur.")
            return await super().run_stdio_async()

        async def run_streamable_http_async(self):
            self._check_network_allowed()
            return await super().run_streamable_http_async()

        def sse_app(self, mount_path=None):
            self._check_network_allowed()
            return super().sse_app(mount_path=mount_path)

        def streamable_http_app(self):
            self._check_network_allowed()
            return super().streamable_http_app()

        async def call_tool(self, name, arguments):
            if pilot_bootstrap:
                raise ValueError("Le bootstrap n'expose aucun outil.")
            if audit is None or not name.startswith("memory_"):
                return await super().call_tool(name, arguments)
            known = {"memory_context", "memory_save", "memory_search", "memory_recent",
                     "memory_get", "memory_forget", "memory_stats", "memory_update",
                     "memory_history", "memory_related", "memory_stage"}
            operation = name if name in known else "memory_unknown"
            if isinstance(arguments, dict):
                if name == "memory_forget" and arguments.get("hard") is True:
                    operation = "memory_forget_hard"
                elif name == "memory_stats" and arguments.get("compact") is True:
                    operation = "memory_compact"
            request_id = uuid.uuid4().hex
            audit.write(operation, "attempt", request_id)
            def finish(phase):
                try:
                    audit.write(operation, phase, request_id)
                except AuditError:
                    raise AuditError(
                        "Journal final indisponible : résultat incertain, une mutation a pu être appliquée."
                    ) from None
            try:
                context = self.get_context()
                result = await self._tool_manager.call_tool(name, arguments, context=context,
                                                            convert_result=False)
                failed = ((isinstance(result, dict) and
                           ("error" in result or result.get("ok") is False or result.get("forgotten") is False))
                          or (isinstance(result, str) and result.startswith("Erreur mémoire :")))
                converted = self._tool_manager.get_tool(name).fn_metadata.convert_result(result)
            except BaseException:
                finish("error")
                raise
            finish("error" if failed else "success")
            return converted

    class ScopedStore(MemoryStore):
        def __init__(self, path, default_project, encryption_key):
            if not secure_pilot:
                return super().__init__(path, default_project, encryption_key)
            # Même verrou coopératif que MemoryStore, tenu de la décision de
            # création jusqu'à la fin des vérifications et de l'initialisation.
            import fcntl
            try:
                import sqlcipher3.dbapi2 as sqlcipher
            except ImportError:
                raise RuntimeError("SQLCipher est requis pour ouvrir une base chiffrée.") from None
            self._encryption_key = encryption_key
            self._dbapi = sqlcipher
            self.db_path = Path(path).expanduser().resolve()
            self._read_only = False
            self.default_project = default_project.strip()
            dir_fd = os.open(self.db_path.parent, os.O_RDONLY)
            try:
                fcntl.flock(dir_fd, fcntl.LOCK_EX)
                if pilot_bootstrap:
                    try:
                        fd = os.open(self.db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    except FileExistsError:
                        raise ValueError("Le bootstrap exige une base inexistante.") from None
                    os.close(fd)
                    created = True
                else:
                    if not self.db_path.is_file():
                        raise ValueError("Le profil secure-pilot exige une base existante.")
                    if self.db_path.stat().st_mode & 0o077 or self.db_path.stat().st_size == 0:
                        raise ValueError("Base existante non privée ou incomplète.")
                    created = False
                self._init_db(created)
            finally:
                os.close(dir_fd)

        def _visibility(self, project):
            if allow_global:
                return super()._visibility(project)
            return "(active = 1 AND scope = 'project' AND project = ?)", [project]

        def _init_db(self, created):
            if secure_pilot and not created:
                # Contrôle en lecture seule avant toute initialisation d'une base existante.
                self._validate_pilot_audit()
                self._verify_pilot_checkpoint()
            super()._init_db(created)
            if secure_pilot:
                self._validate_pilot_audit()
                self._verify_pilot_checkpoint()
                if created:
                    # Une panne avant ce commit laisse une base à examiner par
                    # l'administrateur, jamais à réinitialiser automatiquement.
                    with self._tx() as con:
                        con.execute("BEGIN IMMEDIATE")
                        self._audit(con, "pilot_bootstrap", secrets.token_hex(32))
                try:
                    self.audit_recent(limit=1)
                except Exception:
                    raise ValueError("Journal transactionnel inutilisable.") from None

        def _verify_pilot_checkpoint(self):
            try:
                if not self.audit_verify_checkpoint(checkpoint):
                    raise ValueError("Ancrage incorrect.")
            except Exception:
                raise ValueError("Journal transactionnel : vérification de l'ancrage échouée.") from None

        def _validate_pilot_audit(self):
            try:
                with self._tx(readonly=True) as con:
                    marker = con.execute(
                        "SELECT value FROM meta WHERE key = 'audit_enabled'"
                    ).fetchall()
                    columns = con.execute("PRAGMA table_info(audit_events)").fetchall()
                    schema = [(row[1], row[2].upper(), row[3], row[4], row[5]) for row in columns]
                    expected = [
                        ("id", "INTEGER", 0, None, 1),
                        ("timestamp", "TEXT", 1, None, 0),
                        ("action", "TEXT", 1, None, 0),
                        ("result", "TEXT", 1, None, 0),
                        ("entry_id", "INTEGER", 0, None, 0),
                        ("scope", "TEXT", 0, None, 0),
                    ]
                    table = con.execute(
                        "SELECT type FROM sqlite_master WHERE name = 'audit_events'"
                    ).fetchone()
                    trigger = con.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='trigger' "
                        "AND tbl_name IN ('audit_events', 'entries', 'meta') LIMIT 1"
                    ).fetchone()
                    if (len(marker) != 1 or marker[0][0] != "1" or not table
                            or table[0] != "table" or schema != expected or trigger):
                        raise ValueError("Journal transactionnel absent ou invalide.")
            except Exception:
                raise ValueError("Journal transactionnel absent ou invalide, ou base chiffrée inaccessible.") from None

    locked_project = (default_project if default_project is not None
                      else os.environ.get("MEMOIRE_PROJET", "")).strip() or os.getcwd()
    store = ScopedStore(db_path, default_project=locked_project, encryption_key=encryption_key)
    mcp = AuditedFastMCP("memoire-partagee", instructions=INSTRUCTIONS, host=host, port=port, log_level="WARNING")
    if pilot_bootstrap:
        return mcp
    if secure_pilot and audit_log is not None:
        audit = AuditLog(audit_log)

    def register_project(project: str) -> None:
        """Ajoute au registre un projet nouveau (idempotent). Une erreur ne bloque jamais l'enregistrement."""
        if secure_pilot or not project or not project.strip():
            return
        try:
            AccessRegistry(access_db_path).ensure_project(project)
        except Exception as exc:  # noqa: BLE001 - le registre est secondaire pour la sauvegarde
            print(f"Registre projet non mis à jour : {type(exc).__name__}", file=sys.stderr)

    def checked_project(project: str) -> str:
        requested = project.strip()
        if not requested or requested == locked_project:
            return locked_project
        # Nom court ou chemin complet : même résultat. Projets activés relus à chaque appel.
        # Hors secure-pilot uniquement ; en cas d'erreur de lecture, aucun projet n'est ajouté.
        allowed = set() if secure_pilot else set(read_mcp_projects(access_db_path))
        allowed.add(locked_project)
        resolved = resolve_project(requested, allowed)
        if resolved is None:
            if sum(1 for k in allowed if same_project(requested, k)) > 1:
                raise ValueError("Nom de projet ambigu : précisez le chemin complet.")
            raise ValueError("Projet hors du périmètre du serveur.")
        return resolved

    project_check_mode = (project_check or os.environ.get("MEMOIRE_PROJECT_CHECK") or "warn").strip().lower()
    if project_check_mode not in ("warn", "strict", "off"):
        project_check_mode = "warn"

    def _tags_text(tags: object) -> str:
        if isinstance(tags, str):
            return tags
        if isinstance(tags, (list, tuple)):
            return " ".join(t for t in tags if isinstance(t, str))
        return ""

    def project_hint(requested: str, checked: str, *texts: str) -> dict | None:
        """Signale un contenu qui cite un autre projet activé alors que le projet par défaut est utilisé.

        Mode `warn` (défaut) : l'entrée est enregistrée, la réponse porte un avertissement.
        Mode `strict` : refus avant enregistrement. Mode `off` : aucun contrôle.
        """
        if requested.strip() or project_check_mode == "off":
            return None
        allowed = set() if secure_pilot else set(read_mcp_projects(access_db_path))
        allowed.add(locked_project)
        text = "\n".join(t for t in texts if isinstance(t, str) and t)
        others = project_mentions(text, allowed, exclude=checked)
        if not others:
            return None
        names = ", ".join(short_name(p) for p in others)
        message = (f"Le contenu cite aussi {names} mais l'entrée est rangée sous {checked} : "
                   f"passe project= pour la ranger dans l'autre projet.")
        if project_check_mode == "strict":
            raise ValueError(message)
        return {"warning": message, "suggested_projects": others}

    @mcp.tool()
    def memory_projects() -> dict:
        """Liste les projets accessibles depuis ce serveur : chemin complet, nom court, description.
        `project` accepte indifféremment le nom court ou le chemin complet ; vide = projet par défaut."""
        default = locked_project
        items = [{"project": default, "name": short_name(default), "description": "", "default": True}]
        seen = {default}
        if not secure_pilot:
            for item in read_mcp_project_details(access_db_path):
                if item["project"] not in seen:
                    items.append({**item, "default": False})
                    seen.add(item["project"])
        return {"default": default, "projects": items}

    @mcp.tool()
    def memory_context(query: str = "", project: str = "", limit: int = 8, max_chars: int = 4000) -> str:
        """Récupère un bloc markdown compact de mémoires pertinentes à injecter dans le raisonnement.
        query vide = mémoires récentes. project vide = projet par défaut du serveur (MEMOIRE_PROJET)."""
        try:
            return store.context(query, project=checked_project(project), limit=limit, max_chars=max_chars)
        except ValueError as exc:
            return f"Erreur mémoire : {exc}"

    @mcp.tool()
    def memory_save(content: str, summary: str = "", tags: list[str] | None = None, scope: str = "project",
                    project: str = "", source: str = "", kind: str = "note", importance: int = 3,
                    key: str = "", pinned: bool | None = None, ttl_days: int | None = None,
                    true_since: str = "") -> dict:
        """Enregistre un fait durable (dédupliqué par contenu, ou mis à jour par `key`).
        scope: project|global ; kind: note|decision|convention|interface|test|piege|mission|spec|playbook|precedent|preference|handoff ;
        key: clé stable réutilisée pour mettre à jour ; pinned: prioritaire ; ttl_days: expiration en jours (0 = sans) ;
        true_since: date ISO de validité. Refuse les contenus qui ressemblent à des secrets.
        project: nom court ou chemin complet (même résultat) ; vide = projet par défaut (voir memory_projects).
        Si `project` est vide et que le contenu cite un autre projet activé, la réponse porte un
        avertissement (ou l'appel est refusé en mode strict)."""
        try:
            checked = checked_project(project)
            scope_norm = (scope or "project").strip().lower()
            if scope_norm == "global" and not admin_global_write:
                raise ValueError("Écriture globale réservée au mode administratif explicite.")
            hint = None if scope_norm == "global" else project_hint(
                project, checked, content, summary, key, _tags_text(tags))
            rec = store.save(content, summary=summary, tags=tags, scope=scope, project=checked,
                             source=source, kind=kind, importance=importance, key=key,
                             pinned=pinned, ttl_days=ttl_days, true_since=true_since)
            if scope_norm != "global":
                register_project(checked)
            result = {"ok": True, **rec}
            if hint:
                result.update(hint)
            return result
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    @mcp.tool()
    def memory_update(entry_id: str, content: str | None = None, summary: str | None = None,
                      tags: list[str] | None = None, kind: str = "", importance: int = 0,
                      pinned: bool | None = None, true_since: str | None = None,
                      ttl_days: int | None = None, project: str = "") -> dict:
        """Corrige une entrée visible par id en conservant l'historique des versions."""
        try:
            checked = checked_project(project)
            eid = store._normalize_id(entry_id)
            raw = store._get_raw(eid)
            if raw is None:
                return {"ok": False, "error": "introuvable ou hors périmètre"}
            if raw["scope"] == "global":
                if not allow_global:
                    return {"ok": False, "error": "introuvable ou hors périmètre"}
                if not admin_global_write:
                    return {"ok": False, "error": "Modification globale réservée au mode administratif explicite."}
            rec = store.update(eid, content=content, summary=summary, tags=tags, kind=kind,
                               importance=importance, pinned=pinned, true_since=true_since,
                               ttl_days=ttl_days, project=checked)
            if rec is None:
                return {"ok": False, "error": "introuvable ou hors périmètre"}
            return {"ok": True, **rec}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    @mcp.tool()
    def memory_search(query: str, project: str = "", limit: int = 8, tags: list[str] | None = None,
                      kind: str = "", since: str = "", as_of: str = "",
                      include_expired: bool = False) -> dict:
        """Recherche plein texte dans le projet verrouillé et, si activées, les mémoires globales.
        since/as_of: bornes ISO ; include_expired: inclure les entrées expirées."""
        try:
            items = store.search(query, project=checked_project(project), limit=limit, tags=tags or None,
                                 kind=kind, since=since, as_of=as_of, include_expired=include_expired)
            return {"count": len(items), "results": items}
        except ValueError as exc:
            return {"count": 0, "results": [], "error": str(exc)}

    @mcp.tool()
    def memory_recent(limit: int = 20, project: str = "", kind: str = "", tags: list[str] | None = None,
                      since: str = "", as_of: str = "", include_expired: bool = False) -> dict:
        """Liste les mémoires actives visibles pour le projet verrouillé et, si activées, les globales."""
        try:
            items = store.recent(limit=limit, project=checked_project(project), kind=kind, tags=tags or None,
                                 since=since, as_of=as_of, include_expired=include_expired)
            return {"count": len(items), "results": items}
        except ValueError as exc:
            return {"count": 0, "results": [], "error": str(exc)}

    @mcp.tool()
    def memory_history(entry_id: str, project: str = "") -> dict:
        """Lit une entrée visible et les versions antérieures conservées par memory_update."""
        try:
            checked = checked_project(project)
            result = store.history(entry_id, project=checked)
            if result is None:
                return {"found": False, "entry": None, "versions": []}
            return {"found": True, **result}
        except Exception as exc:
            return {"found": False, "entry": None, "versions": [], "error": str(exc)}

    @mcp.tool()
    def memory_related(entity: str, hops: int = 1, limit: int = 20, project: str = "") -> dict:
        """Entrées reliées à une entité (tag, clé ou texte) par tags partagés, 1 à 3 sauts."""
        try:
            items = store.related(entity, hops=hops, limit=limit, project=checked_project(project))
            return {"count": len(items), "results": items}
        except ValueError as exc:
            return {"count": 0, "results": [], "error": str(exc)}

    @mcp.tool()
    def memory_stage(facts: list[dict], scope: str = "project", project: str = "",
                     source: str = "") -> dict:
        """Enregistre un lot de 1 à 20 faits (mêmes champs que memory_save par élément).
        Le contrôle de cohérence de projet (avertissement ou refus) s'applique à chaque fait."""
        try:
            checked = checked_project(project)
            scope_norm = (scope or "project").strip().lower()
            if scope_norm == "global" and not admin_global_write:
                raise ValueError("Écriture globale réservée au mode administratif explicite.")
            if not isinstance(facts, list) or not (1 <= len(facts) <= 20):
                raise ValueError("facts doit contenir 1 à 20 éléments.")
            results = []
            for index, fact in enumerate(facts):
                if not isinstance(fact, dict):
                    results.append({"index": index, "ok": False, "error": "élément invalide"})
                    continue
                content = fact.get("content", fact.get("text", ""))
                if not isinstance(content, str) or not content.strip():
                    results.append({"index": index, "ok": False, "error": "Contenu vide."})
                    continue
                tags = fact.get("tags")
                if tags is not None and not isinstance(tags, (list, str)):
                    results.append({"index": index, "ok": False, "error": "tags invalides."})
                    continue
                try:
                    hint = None if scope_norm == "global" else project_hint(
                        project, checked, content, str(fact.get("summary") or ""),
                        str(fact.get("key") or ""), _tags_text(tags))
                    rec = store.save(
                        content, summary=str(fact.get("summary") or ""), tags=tags, scope=scope,
                        project=checked, source=str(fact.get("source") or source),
                        kind=str(fact.get("kind") or "note"), importance=fact.get("importance") or 3,
                        key=fact.get("key") or "", pinned=fact.get("pinned"),
                        ttl_days=fact.get("ttl_days"),
                        true_since=str(fact.get("true_since") or ""),
                    )
                    if scope_norm != "global":
                        register_project(checked)
                    entry = {"index": index, "ok": True, "ref": rec["ref"], "entry": rec}
                    if hint:
                        entry.update(hint)
                    results.append(entry)
                except (ValueError, TypeError) as exc:
                    results.append({"index": index, "ok": False, "error": str(exc)})
            return {"count": len(results),
                    "saved": sum(1 for r in results if r["ok"]), "results": results}
        except ValueError as exc:
            return {"count": 0, "saved": 0, "results": [], "error": str(exc)}

    @mcp.tool()
    def memory_get(entry_id: str, project: str = "") -> dict:
        """Lit une entrée visible ; le compteur global reste inchangé hors mode administratif."""
        try:
            checked = checked_project(project)
            eid = store._normalize_id(entry_id)
            # La lecture globale ne doit pas modifier son compteur d'utilisation.
            with store._tx() as con:
                cond, params = store._visibility(checked)
                row = con.execute(f"SELECT * FROM entries WHERE id = ? AND {cond}",
                                  [eid, *params]).fetchone()
            if row is not None and row["scope"] == "global" and not admin_global_write:
                rec = store._row_to_record(row)
            else:
                rec = store.get(eid, project=checked)
            return {"found": rec is not None, "entry": rec}
        except Exception as exc:
            return {"found": False, "error": str(exc)}

    @mcp.tool()
    def memory_forget(entry_id: str, project: str = "", hard: bool = False) -> dict:
        """Oublie une entrée si le serveur l'autorise ; hard=true la supprime définitivement."""
        try:
            checked = checked_project(project)
            if not allow_destructive:
                raise ValueError("Opérations destructives désactivées sur ce serveur.")
            rec = store._get_raw(store._normalize_id(entry_id)) if allow_global else None
            if rec is not None and rec["scope"] == "global" and not admin_global_write:
                raise ValueError("Oubli global réservé au mode administratif explicite.")
            return store.forget(entry_id, project=checked, hard=hard)
        except Exception as exc:
            return {"forgotten": False, "error": str(exc)}

    @mcp.tool()
    def memory_stats(project: str = "", compact: bool = False) -> dict:
        """Statistiques des entrées visibles uniquement ; le compactage nécessite une autorisation explicite."""
        try:
            checked = checked_project(project)
            if compact:
                if not allow_destructive:
                    raise ValueError("Opérations destructives désactivées sur ce serveur.")
                store.compact()
            rows = store._visible_rows(checked)
            records = [store._row_to_record(row) for row in rows]
            by_scope, by_kind, by_project = {}, {}, {}
            for rec in records:
                for counts, key in ((by_scope, rec["scope"]), (by_kind, rec["kind"]),
                                    (by_project, rec["project"] or "(global)")):
                    counts[key] = counts.get(key, 0) + 1
            return {"entries_active": len(rows), "entries_visible": len(rows),
                    "payload_bytes": sum(len(row["payload"] or b"") for row in rows),
                    "by_scope": by_scope, "by_kind": by_kind, "by_project": by_project}
        except Exception as exc:
            return {"error": str(exc)}

    return mcp


PILOT_UNAVAILABLE = (
    "Profil secure-pilot indisponible : identité authentifiée et témoin externe anti-retour non intégrés."
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serveur MCP Mémoire partagée (SQLite compressé, sans clé API).")
    parser.add_argument("--version", action="version", version=f"memoire-partagee {__version__}")
    parser.add_argument("--db", default=None, help=f"Base SQLite (défaut : {DEFAULT_DB_PATH})")
    parser.add_argument("--project", default=None, help="Projet par défaut (défaut : env MEMOIRE_PROJET, sinon dossier courant du processus MCP)")
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio", help="Transport MCP (défaut : stdio)")
    parser.add_argument("--host", default="127.0.0.1", help="Hôte pour streamable-http (défaut : 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port pour streamable-http (défaut : 8765)")
    parser.add_argument("--project-check", choices=["warn", "strict", "off"], default=None,
                        help="Contrôle de cohérence projet à l'écriture : warn (défaut), strict (refus), off ; "
                             "env MEMOIRE_PROJECT_CHECK")
    parser.add_argument("--allow-global", action="store_true", help="Autoriser la lecture des mémoires globales")
    parser.add_argument("--admin-global-write", action="store_true", help="Mode administratif : autoriser les modifications globales (exige --allow-global)")
    parser.add_argument("--allow-destructive", action="store_true", help="Autoriser oubli, suppression définitive et compactage")
    parser.add_argument("--allow-unauthenticated-http", action="store_true", help="Autoriser explicitement HTTP sans authentification")
    parser.add_argument("--audit-log", help="Journal JSONL local facultatif, fichier privé")
    parser.add_argument("--access-db", default=None,
                        help="Registre projets/accès (défaut : ~/.local/share/opencode/memoire_partagee_access.db)")
    parser.add_argument("--encrypted-key-fd", type=int, default=None,
                        help="Descripteur hérité contenant 32 octets de clé SQLCipher brute")
    parser.add_argument("--secure-pilot", action="store_true",
                        help="Profil pilote indisponible tant que ses garanties ne sont pas intégrées.")
    parser.add_argument("--trusted-checkpoint-file", help="Fichier JSON d'ancrage de confiance externe")
    parser.add_argument("--pilot-bootstrap", action="store_true", help="Créer explicitement une nouvelle base pilote")
    parser.add_argument("--synthetic-trust-test", action="store_true",
                        help="Lancer uniquement le serveur MCP synthétique de test (stdio, bases temporaires, clés éphémères)")
    parser.add_argument("--no-dashboard", action="store_true",
                        help="Ne pas démarrer automatiquement le dashboard local avec le serveur")
    parser.add_argument("--dashboard-port", type=int,
                        default=os.environ.get("MEMOIRE_DASHBOARD_PORT", "8787"),
                        help="Port du dashboard local (défaut : 8787 ou env MEMOIRE_DASHBOARD_PORT)")
    parser.add_argument("--dashboard-open-browser", action="store_true",
                        help="Ouvrir aussi le navigateur au démarrage du dashboard (désactivé par défaut)")
    args = parser.parse_args(argv)
    if args.synthetic_trust_test:
        if (args.secure_pilot or args.pilot_bootstrap or args.trusted_checkpoint_file
                or args.db or args.project or args.transport != "stdio"
                or args.allow_global or args.admin_global_write or args.allow_destructive
                or args.allow_unauthenticated_http or args.encrypted_key_fd is not None
                or args.audit_log):
            parser.error("--synthetic-trust-test est isolé : stdio uniquement, sans --db ni options du serveur principal.")
        try:
            from memoire.mcp_trust_bridge_experimental import build_ephemeral_synthetic_server
            server, synthetic_root = build_ephemeral_synthetic_server()
        except ImportError:
            parser.error("Mode test synthétique indisponible : dépendance cryptography requise.")
        import atexit
        import shutil
        atexit.register(lambda: shutil.rmtree(synthetic_root, ignore_errors=True))
        server.run(transport="stdio")
        return 0
    if args.secure_pilot:
        parser.error(PILOT_UNAVAILABLE)
    elif args.trusted_checkpoint_file is not None or args.pilot_bootstrap:
        parser.error("--trusted-checkpoint-file et --pilot-bootstrap exigent --secure-pilot.")
    if args.encrypted_key_fd is not None and not args.db:
        parser.error("--encrypted-key-fd exige un chemin --db explicite.")
    if args.transport == "streamable-http" and not args.allow_unauthenticated_http:
        parser.error("HTTP ne dispose pas d'authentification ; utilisez --allow-unauthenticated-http explicitement.")
    if args.transport == "streamable-http":
        try:
            loopback = ipaddress.ip_address(args.host).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            parser.error("HTTP sans authentification est limité aux adresses loopback.")
        print("Attention : serveur HTTP sans authentification.", file=sys.stderr)
    if args.admin_global_write and not args.allow_global:
        parser.error("--admin-global-write exige --allow-global.")
    default_project = args.project or os.environ.get("MEMOIRE_PROJET", "").strip() or os.getcwd()
    try:
        key = read_encryption_key(args.encrypted_key_fd) if args.encrypted_key_fd is not None else None
    except ValueError as exc:
        parser.error(str(exc))
    try:
        server = build_server(args.db or DEFAULT_DB_PATH, default_project=default_project, host=args.host, port=args.port,
                              access_db_path=args.access_db, project_check=args.project_check,
                              allow_global=args.allow_global, allow_destructive=args.allow_destructive,
                              admin_global_write=args.admin_global_write, audit_log=args.audit_log,
                              encryption_key=key, secure_pilot=args.secure_pilot,
                              trusted_checkpoint_file=args.trusted_checkpoint_file,
                              pilot_bootstrap=args.pilot_bootstrap)
    except Exception as exc:
        if not args.secure_pilot:
            raise
        if str(exc) == "SQLCipher est requis pour ouvrir une base chiffrée.":
            parser.error("Échec du profil secure-pilot : moteur SQLCipher indisponible.")
        if str(exc).startswith("Journal transactionnel"):
            parser.error(str(exc))
        parser.error("Échec du profil secure-pilot : base chiffrée, clé ou SQLCipher invalide.")
    if (not args.pilot_bootstrap and not args.no_dashboard
            and os.environ.get("MEMOIRE_NO_DASHBOARD") != "1"):
        try:
            from memoire.dashboard import start_dashboard_background
            url, state = start_dashboard_background(
                db_path=args.db or DEFAULT_DB_PATH, encryption_key=key,
                host="127.0.0.1", port=args.dashboard_port,
                open_in_browser=args.dashboard_open_browser)
            if state == "foreign":
                print(f"Dashboard non démarré : le port {args.dashboard_port} est déjà utilisé.",
                      file=sys.stderr)
        except Exception as exc:
            print(f"Dashboard non démarré : {exc}", file=sys.stderr)
    if not args.pilot_bootstrap:
        server.run(transport=args.transport)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
