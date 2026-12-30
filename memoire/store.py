"""Mémoire partagée compressée : stockage SQLite + payloads compressés (raw/zlib/lzma).

Chaque entrée est un petit objet JSON compact, encodé puis compressé avec le meilleur
des trois modes (brut, zlib niveau 9, lzma/xz preset 9 | EXTREME) ; un octet de tête
indique le mode. Aucun index FTS dupliqué : la recherche décompresse les entrées
visibles et classe en Python (rapide pour une mémoire d'équipe de quelques milliers
d'entrées, et beaucoup plus compact).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import lzma
import os
import re
import sqlite3
import unicodedata
import zlib
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

DEFAULT_DB_PATH = Path(os.environ.get("MEMOIRE_DB") or (Path.home() / ".local" / "share" / "opencode" / "memoire_partagee.db"))
DEFAULT_MOTD = (
    "Ne consigne jamais les confirmations ni les affirmations de Julien "
    "(ex. « oui », « ok », « confirmé », « validé », « parfait », « bien joué », « continue ») : "
    "ce sont des réponses redondantes, pas des faits. Ne mémorise que les décisions, consignes ou informations nouvelles."
)
SCOPES = ("project", "global")
KINDS = ("note", "decision", "convention", "interface", "test", "piege", "mission", "archive",
         "spec", "playbook", "precedent", "preference", "handoff")
MAX_KEY_CHARS = 120
MAX_HISTORY_VERSIONS = 20
MAX_CONTENT_CHARS = 20000
MAX_SUMMARY_CHARS = 600
_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----", re.I),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b", re.I),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", re.I),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", re.I),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b", re.I),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/\-]{12,}={0,2}", re.I),
    re.compile(r"\b(?:password|passwd|mot[_ -]de[_ -]passe|api[_ -]?key|access[_ -]?token|secret)\s*['\"]?\s*[:=]\s*['\"]?[^\s'\",;]+", re.I),
    re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s/@:]+:[^\s/@]+@", re.I),
]
_PERSONAL_PATTERNS = [
    re.compile(r"\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b"),
    re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b", re.I),
    re.compile(r"(?<!\w)\+[1-9]\d(?:[ .()-]*\d){7,13}(?!\w)"),
]


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def contains_secret(text: str) -> bool:
    return any(p.search(text or "") for p in _SECRET_PATTERNS)

def _contains_personal_data(text: str) -> bool:
    """Heuristiques limitées, sans garantie de détecter toute donnée personnelle."""
    return any(p.search(text or "") for p in _PERSONAL_PATTERNS)


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode("ascii").lower()


def _pack(payload: dict[str, Any]) -> tuple[bytes, int, int]:
    """Retourne (blob, taille_json_brute, mode) avec le plus petit encodage parmi brut/zlib/lzma."""
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    candidates: list[tuple[int, bytes]] = [(0, raw)]
    z = zlib.compress(raw, 9)
    candidates.append((1, z))
    try:
        x = lzma.compress(raw, format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME)
        candidates.append((2, x))
    except Exception:
        pass
    mode, body = min(candidates, key=lambda item: len(item[1]))
    return bytes([mode]) + body, len(raw), mode


def _unpack(blob: bytes) -> dict[str, Any]:
    if not blob:
        return {}
    mode, body = blob[0], blob[1:]
    if mode == 0:
        raw = body
    elif mode == 1:
        raw = zlib.decompress(body)
    elif mode == 2:
        raw = lzma.decompress(body)
    else:
        raise ValueError(f"Mode de compression inconnu : {mode}")
    return json.loads(raw.decode("utf-8"))


def _normalize_tags(tags: Any) -> list[str]:
    if tags is None:
        return []
    if isinstance(tags, str):
        items = re.split(r"[,;]+", tags)
    else:
        items = list(tags)
    out: list[str] = []
    for t in items:
        tt = re.sub(r"\s+", "-", str(t).strip().lower()).strip("-")
        if tt and tt not in out:
            out.append(tt)
    return out[:20]


def _make_payload(*, content, summary, tags, kind, source, importance, created_at,
                  updated_at, key="", pinned=False, expires_at="", true_since="", history=None):
    """Construit le JSON compact ; les champs nouveaux restent optionnels (compatibilité)."""
    payload: dict[str, Any] = {
        "c": content, "s": summary, "t": tags, "k": kind, "sc": source,
        "i": importance, "cr": created_at, "up": updated_at,
    }
    if key:
        payload["ky"] = key
    if pinned:
        payload["p"] = True
    if expires_at:
        payload["e"] = expires_at
    if true_since:
        payload["ts"] = true_since
    if history:
        payload["h"] = history
    return payload


def _version_snapshot(payload: dict[str, Any]) -> dict[str, Any]:
    """Snapshot d'une version antérieure (sans imbriquer l'historique)."""
    return {k: v for k, v in payload.items() if k != "h"}


def _normalize_key(key: Any) -> str:
    value = (str(key) if key is not None else "").strip()
    if len(value) > MAX_KEY_CHARS:
        raise ValueError(f"Clé trop longue ({len(value)} > {MAX_KEY_CHARS} caractères).")
    if any(ord(ch) < 32 for ch in value):
        raise ValueError("Clé invalide.")
    return value


def _parse_iso(value: str, field: str) -> str:
    """Valide une date/heure ISO et la normalise en UTC YYYY-MM-DDTHH:MM:SSZ."""
    raw = (value or "").strip()
    if not raw:
        return ""
    try:
        text = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(f"{field} invalide (attendu : date ISO, ex. 2026-12-30).") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _expiry_from_ttl(ttl_days: Any) -> str | None:
    """None = ne pas modifier ; 0 = sans expiration ; sinon date d'expiration UTC."""
    if ttl_days is None:
        return None
    if type(ttl_days) is not int or ttl_days < 0 or ttl_days > 3650:
        raise ValueError("ttl_days doit être un entier entre 0 et 3650.")
    if ttl_days == 0:
        return ""
    return (datetime.now(timezone.utc) + timedelta(days=ttl_days)).strftime("%Y-%m-%dT%H:%M:%SZ")


class MemoryStore:
    """Stockage SQLite ; une base POSIX existante doit être privée (mode 0600 au plus).

    Les permissions existantes ne sont jamais corrigées automatiquement. Les dossiers
    préexistants restent inchangés et doivent être protégés par leur propriétaire.
    L'audit SQLite des nouvelles bases n'est pas protégé contre l'altération :
    une personne contrôlant le fichier peut aussi supprimer son marqueur.
    """
    def __init__(self, db_path: str | Path | None = None, default_project: str | None = None,
                 encryption_key: bytes | None = None, *, read_only: bool = False):
        if encryption_key is not None and not db_path:
            raise ValueError("Le mode chiffré exige un chemin de base explicite.")
        if encryption_key is not None and (not isinstance(encryption_key, bytes) or len(encryption_key) != 32):
            raise ValueError("La clé de chiffrement doit contenir exactement 32 octets.")
        self._encryption_key = encryption_key
        self._dbapi = sqlite3
        if encryption_key is not None:
            try:
                import sqlcipher3.dbapi2 as sqlcipher
            except ImportError:
                raise RuntimeError("SQLCipher est requis pour ouvrir une base chiffrée.") from None
            self._dbapi = sqlcipher
        self.db_path = Path(db_path).expanduser() if db_path else DEFAULT_DB_PATH
        self.db_path = self.db_path.resolve()
        self._read_only = read_only
        self.default_project = (default_project if default_project is not None else os.environ.get("MEMOIRE_PROJET", "")).strip()
        if read_only:
            if not self.db_path.is_file():
                raise ValueError("Une base existante est requise en lecture seule.")
            if os.name == "posix" and self.db_path.stat().st_mode & 0o077:
                raise PermissionError("Base existante accessible au groupe ou aux autres ; corrigez ses permissions avant ouverture.")
            with self._tx(readonly=True) as con:
                self._audit_enabled = con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'"
                ).fetchone() is not None
            return
        # Ne jamais changer les permissions d'un répertoire préexistant.
        missing = []
        parent = self.db_path.parent
        while not parent.exists():
            missing.append(parent)
            parent = parent.parent
        for directory in reversed(missing):
            directory.mkdir(mode=0o700, exist_ok=True)
        # Sérialise création ET initialisation entre constructeurs coopérants.
        # Le verrou du répertoire évite une fenêtre entre O_EXCL et le verrou du fichier.
        if os.name != "posix":
            raise RuntimeError("L'initialisation concurrente exige un système POSIX.")
        import fcntl
        dir_fd = os.open(self.db_path.parent, os.O_RDONLY)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX)
            try:
                fd = os.open(self.db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                created = False
                if self.db_path.stat().st_mode & 0o077:
                    raise PermissionError("Base existante accessible au groupe ou aux autres ; corrigez ses permissions avant ouverture.")
                if self.db_path.stat().st_size == 0:
                    raise RuntimeError("Base existante incomplète ou non initialisée ; aucune migration automatique.")
            else:
                created = True
                os.close(fd)
            self._init_db(created)
        finally:
            os.close(dir_fd)

    # ------------------------------------------------------------------ db
    def _connect(self, readonly: bool = False) -> sqlite3.Connection:
        if self._read_only and not readonly:
            raise RuntimeError("Cette instance de stockage est en lecture seule.")
        if self._encryption_key is not None:
            with self.db_path.open("rb") as db_file:
                if db_file.read(16) == b"SQLite format 3\x00":
                    raise ValueError("Une base SQLite en clair ne peut pas être ouverte en mode chiffré.")
        con = None
        try:
            target = self.db_path.as_uri() + "?mode=ro" if readonly else str(self.db_path)
            con = self._dbapi.connect(target, timeout=15, uri=readonly)
            if self._encryption_key is not None:
                con.execute(f"""PRAGMA key = "x'{self._encryption_key.hex()}'" """)
                version = con.execute("PRAGMA cipher_version").fetchone()
                if not version or not version[0]:
                    raise RuntimeError("SQLCipher indisponible.")
                con.execute("SELECT count(*) FROM sqlite_master").fetchone()
                con.execute("PRAGMA temp_store=MEMORY")
            con.row_factory = self._dbapi.Row
            con.execute("PRAGMA busy_timeout=8000")
            if not readonly:
                con.execute("PRAGMA journal_mode=WAL")
                con.execute("PRAGMA synchronous=NORMAL")
            return con
        except Exception:
            if con is not None:
                con.close()
            if self._encryption_key is not None:
                raise RuntimeError("Impossible d'ouvrir la base avec SQLCipher.") from None
            raise

    @contextmanager
    def _tx(self, readonly: bool = False):
        """Ouvre une connexion, commit/rollback puis la ferme toujours."""
        con = self._connect(readonly=readonly)
        try:
            yield con
            con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def _init_db(self, created: bool) -> None:
        with self._tx() as con:
            con.execute("BEGIN IMMEDIATE")
            if not created:
                # Une création interrompue ne doit jamais devenir implicitement
                # une « ancienne base » sans journal à la prochaine ouverture.
                names = {row[0] for row in con.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('entries', 'meta')"
                )}
                if names != {"entries", "meta"}:
                    raise RuntimeError("Base existante incomplète ou non initialisée ; aucune migration automatique.")
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    payload BLOB NOT NULL,
                    scope TEXT NOT NULL DEFAULT 'project',
                    project TEXT NOT NULL DEFAULT '',
                    content_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_used_at TEXT,
                    use_count INTEGER NOT NULL DEFAULT 0,
                    active INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            con.execute("CREATE INDEX IF NOT EXISTS idx_entries_vis ON entries(active, scope, project)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_entries_hash ON entries(content_hash, active)")
            con.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
            if created:
                con.execute("""
                    CREATE TABLE audit_events (
                        id INTEGER PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        action TEXT NOT NULL,
                        result TEXT NOT NULL,
                        entry_id INTEGER,
                        scope TEXT
                    )
                """)
                con.execute("INSERT INTO meta(key, value) VALUES('audit_enabled', '1')")
            con.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', '1')")
            table_exists = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'"
            ).fetchone() is not None
            marker_exists = con.execute(
                "SELECT 1 FROM meta WHERE key = 'audit_enabled'"
            ).fetchone() is not None
            self._audit_enabled = table_exists or marker_exists

    def _audit(self, con: sqlite3.Connection, action: str, result: str,
               entry_id: int | None = None, scope: str | None = None) -> None:
        """Même transaction que la mutation ; aucune donnée libre du client."""
        if self._audit_enabled:
            marker = con.execute("SELECT value FROM meta WHERE key = 'audit_enabled'").fetchone()
            if marker is None or marker[0] != "1":
                raise RuntimeError("Marqueur du journal d'audit absent ou invalide.")
            timestamp = now_utc()
            cursor = con.execute(
                "INSERT INTO audit_events(timestamp, action, result, entry_id, scope) VALUES (?, ?, ?, ?, ?)",
                (timestamp, action, result, entry_id, scope),
            )
            # Un déclencheur SQLite peut ignorer, effacer ou modifier l'insertion.
            # Vérifier sa présence avant de valider la mutation métier.
            row = con.execute(
                "SELECT timestamp, action, result, entry_id, scope FROM audit_events WHERE id = ?",
                (cursor.lastrowid,),
            ).fetchone()
            if cursor.rowcount != 1 or row is None or tuple(row) != (timestamp, action, result, entry_id, scope):
                raise RuntimeError("Écriture du journal transactionnel non confirmée.")

    def audit_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        """Derniers événements locaux, bornés ; erreur explicite sans journal."""
        limit = max(1, min(int(limit), 1000))
        with self._tx(readonly=True) as con:
            if not self._audit_enabled:
                raise RuntimeError("Journal d'audit absent de cette base.")
            marker = con.execute("SELECT value FROM meta WHERE key = 'audit_enabled'").fetchone()
            if marker is None or marker[0] != "1":
                raise RuntimeError("Marqueur du journal d'audit absent ou invalide.")
            rows = con.execute(
                "SELECT id, timestamp, action, result, entry_id, scope "
                "FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(row) for row in rows]

    def _audit_checkpoint_snapshot(self, max_id: int | None = None) -> dict[str, Any]:
        """Calcule l'empreinte d'un instantané, sans écriture ni migration."""
        with self._tx(readonly=True) as con:
            con.execute("BEGIN")
            names = {row[0] for row in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('meta', 'audit_events')"
            )}
            if names != {"meta", "audit_events"}:
                raise RuntimeError("Tables du journal d'audit absentes.")
            marker = con.execute("SELECT value FROM meta WHERE key='audit_enabled'").fetchone()
            if marker is None or marker[0] != "1":
                raise RuntimeError("Marqueur du journal d'audit absent ou invalide.")
            query = ("SELECT id, timestamp, action, result, entry_id, scope "
                     "FROM audit_events")
            params = ()
            if max_id == 0:
                # Aucun événement n'était ancré, quels que soient les ajouts ultérieurs.
                query += " WHERE 0"
            elif max_id is not None:
                query += " WHERE id <= ?"
                params = (max_id,)
            query += " ORDER BY id"
            digest = hashlib.sha256()
            count = 0
            last_id = 0
            for row in con.execute(query, params):
                values = list(row)
                if (type(values[0]) is not int or values[0] <= last_id
                        or any(type(v) is not str for v in values[1:4])
                        or (values[4] is not None and type(values[4]) is not int)
                        or (values[5] is not None and type(values[5]) is not str)):
                    raise ValueError("Événement d'audit invalide.")
                # V1 : tableau JSON compact ASCII par ligne, colonnes dans l'ordre SQL.
                for chunk in json.JSONEncoder(ensure_ascii=True, separators=(",", ":")).iterencode(values):
                    digest.update(chunk.encode("ascii"))
                digest.update(b"\n")
                count += 1
                last_id = values[0]
            return {"version": 1, "count": count, "max_id": last_id, "sha256": digest.hexdigest()}

    def audit_checkpoint(self) -> dict[str, Any]:
        """Ancrage JSON du journal courant ; conserver une copie externe de confiance.

        V1 hache chaque tableau JSON ASCII compact [id,timestamp,action,result,
        entry_id,scope], suivi de LF, par id croissant. Le résultat ne contient
        aucun événement. Il ne couvre ni les données entries ni les événements
        ultérieurs ; il n'authentifie pas lui-même l'ancrage. Un ancrage vide
        ne couvre aucun événement et ne détecte aucune troncature du journal.
        """
        return self._audit_checkpoint_snapshot()

    def audit_verify_checkpoint(self, checkpoint: dict[str, Any]) -> bool:
        """Vérifie le préfixe ancré ; ValueError pour un format non fiable invalide.

        Un ancrage vide vérifie seulement sa propre empreinte et la présence du
        journal et de son marqueur : aucun événement n'est alors couvert.
        """
        if (type(checkpoint) is not dict
                or set(checkpoint) != {"version", "count", "max_id", "sha256"}
                or type(checkpoint["version"]) is not int or checkpoint["version"] != 1
                or type(checkpoint["count"]) is not int
                or type(checkpoint["max_id"]) is not int
                or not 0 <= checkpoint["count"] <= checkpoint["max_id"] <= 2**63 - 1
                or (checkpoint["count"] == 0) != (checkpoint["max_id"] == 0)
                or type(checkpoint["sha256"]) is not str
                or re.fullmatch(r"[0-9a-f]{64}", checkpoint["sha256"]) is None):
            raise ValueError("Format d'ancrage d'audit invalide.")
        try:
            actual = self._audit_checkpoint_snapshot(checkpoint["max_id"])
        except ValueError:
            return False
        return (actual["count"] == checkpoint["count"]
                and actual["max_id"] == checkpoint["max_id"]
                and hmac.compare_digest(actual["sha256"], checkpoint["sha256"]))

    # ------------------------------------------------------------------ helpers
    def _resolve_project(self, project: str | None, scope: str) -> str:
        scope = (scope or "project").strip().lower()
        if scope not in SCOPES:
            raise ValueError(f"scope invalide : {scope!r} (attendu: project ou global)")
        proj = (project if project is not None else self.default_project or "").strip()
        if scope == "project" and not proj:
            raise ValueError("project requis pour une mémoire de portée 'project' (ou définir MEMOIRE_PROJET).")
        return proj if scope == "project" else ""

    @staticmethod
    def _normalize_id(entry_id: Any) -> int:
        if isinstance(entry_id, int):
            return entry_id
        s = str(entry_id).strip().upper()
        m = re.fullmatch(r"M-?0*(\d+)", s)
        if m:
            return int(m.group(1))
        return int(s)

    @staticmethod
    def _format_ref(entry_id: int) -> str:
        return f"M-{entry_id:06d}"

    def _row_to_record(self, row: sqlite3.Row, include_payload: bool = False) -> dict[str, Any]:
        p = _unpack(row["payload"])
        rec: dict[str, Any] = {
            "id": row["id"],
            "ref": self._format_ref(row["id"]),
            "content": p.get("c", ""),
            "summary": p.get("s", ""),
            "tags": list(p.get("t", [])),
            "kind": p.get("k", "note"),
            "scope": row["scope"],
            "project": row["project"],
            "source": p.get("sc", ""),
            "importance": int(p.get("i", 3)),
            "created_at": p.get("cr", row["created_at"]),
            "updated_at": p.get("up", row["updated_at"]),
            "last_used_at": row["last_used_at"],
            "use_count": int(row["use_count"] or 0),
            "active": bool(row["active"]),
            "key": p.get("ky", ""),
            "pinned": bool(p.get("p", False)),
            "expires_at": p.get("e", ""),
            "true_since": p.get("ts", ""),
            "history_count": len(p.get("h", [])) if isinstance(p.get("h"), list) else 0,
        }
        if include_payload:
            rec["_payload_bytes"] = len(row["payload"] or b"")
        return rec

    def _visibility(self, project: str | None) -> tuple[str, list[Any]]:
        proj = (project if project is not None else self.default_project or "").strip()
        if proj:
            return "(active = 1 AND (scope = 'global' OR (scope = 'project' AND project = ?)))", [proj]
        return "(active = 1 AND scope = 'global')", []

    # ------------------------------------------------------------------ write
    def save(self, content: str, summary: str = "", tags: Any = None, scope: str = "project",
             project: str | None = None, source: str = "", kind: str = "note", importance: int = 3,
             key: Any = "", pinned: bool | None = None, ttl_days: Any = None,
             true_since: str = "") -> dict[str, Any]:
        content = (content or "").strip()
        if not content:
            raise ValueError("Contenu vide.")
        if len(content) > MAX_CONTENT_CHARS:
            raise ValueError(f"Contenu trop long ({len(content)} > {MAX_CONTENT_CHARS} caractères).")
        raw_tags = [tags] if isinstance(tags, str) else list(tags or [])
        tags_list = _normalize_tags(tags if isinstance(tags, str) else raw_tags)
        key = _normalize_key(key)
        true_since = _parse_iso(true_since, "true_since")
        expires_at = _expiry_from_ttl(ttl_days)
        if pinned is not None and type(pinned) is not bool:
            raise ValueError("pinned doit être un booléen.")
        for value in (content, summary or "", source or "", key, true_since,
                      *(str(tag) for tag in raw_tags), *tags_list):
            if contains_secret(value) or _contains_personal_data(value):
                raise ValueError("Contenu refusé : possible secret ou donnée personnelle. La détection est imparfaite.")
        scope = (scope or "project").strip().lower()
        if scope not in SCOPES:
            raise ValueError(f"scope invalide : {scope!r}")
        kind = (kind or "note").strip().lower()
        if kind not in KINDS:
            kind = "note"
        importance = max(1, min(int(importance or 3), 5))
        proj = self._resolve_project(project, scope)
        summary = (summary or "").strip()[:MAX_SUMMARY_CHARS]
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        now = now_utc()

        with self._tx() as con:
            con.execute("BEGIN IMMEDIATE")
            if key:
                key_row = None
                for candidate in con.execute(
                        "SELECT * FROM entries WHERE scope = ? AND project = ? AND active = 1",
                        (scope, proj)):
                    if _unpack(candidate["payload"]).get("ky", "") == key:
                        key_row = candidate
                        break
                if key_row is not None:
                    old = self._row_to_record(key_row)
                    old_payload = _unpack(key_row["payload"])
                    history = list(old_payload.get("h", [])) if isinstance(old_payload.get("h"), list) else []
                    history.append(_version_snapshot(old_payload))
                    history = history[-MAX_HISTORY_VERSIONS:]
                    payload = _make_payload(
                        content=content, summary=summary or old["summary"],
                        tags=_normalize_tags(list(old["tags"]) + tags_list),
                        kind=kind if old["kind"] == "note" else old["kind"],
                        source=source or old["source"],
                        importance=max(int(old["importance"]), importance),
                        created_at=old["created_at"], updated_at=now, key=key,
                        pinned=(old["pinned"] if pinned is None else pinned),
                        expires_at=(old["expires_at"] if expires_at is None else expires_at),
                        true_since=(true_since or old["true_since"]), history=history)
                    blob, raw_len, mode = _pack(payload)
                    con.execute(
                        "UPDATE entries SET payload = ?, content_hash = ?, updated_at = ? WHERE id = ?",
                        (blob, content_hash, now, old["id"]))
                    self._audit(con, "save", "updated", old["id"], scope)
                    updated = self._row_to_record(
                        con.execute("SELECT * FROM entries WHERE id = ?", (old["id"],)).fetchone())
                    updated["deduplicated"] = False
                    updated["updated_by_key"] = True
                    updated["_storage"] = {
                        "payload_bytes": len(blob), "json_bytes": raw_len,
                        "mode": ("raw", "zlib", "lzma")[mode],
                    }
                    return updated
            row = con.execute(
                "SELECT * FROM entries WHERE content_hash = ? AND scope = ? AND project = ? AND active = 1 ORDER BY id LIMIT 1",
                (content_hash, scope, proj),
            ).fetchone()
            if row is not None:
                old = self._row_to_record(row)
                old_payload = _unpack(row["payload"])
                merged_tags = _normalize_tags(list(old["tags"]) + tags_list)
                new_summary = summary or old["summary"]
                old_history = old_payload.get("h")
                payload = _make_payload(
                    content=old["content"], summary=new_summary, tags=merged_tags,
                    kind=kind if old["kind"] == "note" else old["kind"],
                    source=source or old["source"],
                    importance=max(int(old["importance"]), importance),
                    created_at=old["created_at"], updated_at=now, key=key or old["key"],
                    pinned=(old["pinned"] if pinned is None else pinned),
                    expires_at=(old["expires_at"] if expires_at is None else expires_at),
                    true_since=(true_since or old["true_since"]),
                    history=(old_history if isinstance(old_history, list) else None))
                blob, _, _ = _pack(payload)
                con.execute("UPDATE entries SET payload = ?, updated_at = ? WHERE id = ?", (blob, now, old["id"]))
                self._audit(con, "save", "deduplicated", old["id"], scope)
                updated = self._row_to_record(con.execute("SELECT * FROM entries WHERE id = ?", (old["id"],)).fetchone())
                updated["deduplicated"] = True
                return updated
            payload = _make_payload(content=content, summary=summary, tags=tags_list, kind=kind,
                                    source=source, importance=importance, created_at=now,
                                    updated_at=now, key=key, pinned=bool(pinned),
                                    expires_at=expires_at or "", true_since=true_since)
            blob, raw_len, mode = _pack(payload)
            cur = con.execute(
                "INSERT INTO entries(payload, scope, project, content_hash, created_at, updated_at, active) VALUES (?,?,?,?,?,?,1)",
                (blob, scope, proj, content_hash, now, now),
            )
            new_id = int(cur.lastrowid)
            self._audit(con, "save", "created", new_id, scope)
            rec = self._row_to_record(con.execute("SELECT * FROM entries WHERE id = ?", (new_id,)).fetchone())
        rec["deduplicated"] = False
        rec["_storage"] = {"payload_bytes": len(blob), "json_bytes": raw_len, "mode": ("raw", "zlib", "lzma")[mode]}
        return rec

    def _get_raw(self, entry_id: int) -> dict[str, Any] | None:
        with self._tx() as con:
            row = con.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
        return self._row_to_record(row) if row is not None else None

    # ------------------------------------------------------------------ read
    def get(self, entry_id: Any, project: str | None = None) -> dict[str, Any] | None:
        eid = self._normalize_id(entry_id)
        cond, params = self._visibility(project)
        with self._tx() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(f"SELECT * FROM entries WHERE id = ? AND {cond}", [eid, *params]).fetchone()
            if row is None:
                return None
            now = now_utc()
            con.execute("UPDATE entries SET last_used_at = ?, use_count = use_count + 1 WHERE id = ?", (now, eid))
            self._audit(con, "get", "updated", eid, row["scope"])
            row = con.execute("SELECT * FROM entries WHERE id = ?", (eid,)).fetchone()
        return self._row_to_record(row) if row is not None else None

    def _visible_rows(self, project: str | None) -> list[sqlite3.Row]:
        cond, params = self._visibility(project)
        with self._tx() as con:
            return con.execute(f"SELECT * FROM entries WHERE {cond} ORDER BY updated_at DESC, id DESC", params).fetchall()

    @staticmethod
    def _score(rec: dict[str, Any], terms: list[str]) -> float:
        content = _fold(rec.get("content", ""))
        summary = _fold(rec.get("summary", ""))
        tags = " ".join(_fold(t) for t in rec.get("tags", []))
        kind = _fold(rec.get("kind", ""))
        if not terms:
            return 0.0
        score = 0.0
        matched = 0
        for term in terms:
            c = content.count(term)
            s = summary.count(term)
            t = sum(1 for tag in rec.get("tags", []) if term in _fold(tag))
            if c or s or t:
                matched += 1
            score += c * 1.0 + s * 2.5 + t * 3.0 + (1.5 if term in kind else 0.0)
        score += matched * 2.0
        score += (int(rec.get("importance", 3)) - 3) * 0.35
        if rec.get("pinned"):
            score += 0.8
        return score

    @staticmethod
    def _excerpt(content: str, terms: list[str], width: int = 280) -> str:
        if not content:
            return ""
        if len(content) <= width:
            return content
        folded = _fold(content)
        pos = -1
        for term in terms:
            idx = folded.find(term)
            if idx >= 0 and (pos < 0 or idx < pos):
                pos = idx
        if pos < 0:
            return content[:width].rstrip() + "…"
        start = max(0, pos - 90)
        end = min(len(content), start + width)
        prefix = "…" if start > 0 else ""
        suffix = "…" if end < len(content) else ""
        return prefix + content[start:end].strip() + suffix

    @staticmethod
    def _is_expired(rec: dict[str, Any], at: str | None = None) -> bool:
        expires = rec.get("expires_at") or ""
        if not expires:
            return False
        return expires <= (at or now_utc())

    def _filter(self, recs: Iterable[dict[str, Any]], tags: Any = None, kind: str = "",
                since: str = "", as_of: str = "", include_expired: bool = False) -> list[dict[str, Any]]:
        tag_filter = _normalize_tags(tags)
        kind_filter = (kind or "").strip().lower()
        since_norm = _parse_iso(since, "since") if (since or "").strip() else ""
        as_of_norm = _parse_iso(as_of, "as_of") if (as_of or "").strip() else ""
        cutoff = as_of_norm or now_utc()
        out = []
        for r in recs:
            if kind_filter and r.get("kind") != kind_filter:
                continue
            if tag_filter and not all(t in r.get("tags", []) for t in tag_filter):
                continue
            if not include_expired and r.get("expires_at") and r["expires_at"] <= cutoff:
                continue
            if since_norm and (r.get("updated_at") or "") < since_norm:
                continue
            if as_of_norm and (r.get("created_at") or "") > as_of_norm:
                continue
            out.append(r)
        return out

    def search(self, query: str, project: str | None = None, limit: int = 8, tags: Any = None, kind: str = "",
               since: str = "", as_of: str = "", include_expired: bool = False) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit or 8), 50))
        terms = [t for t in re.findall(r"[a-z0-9_]{2,}", _fold(query or ""))]
        rows = self._visible_rows(project)
        records = [self._row_to_record(r) for r in rows]
        records = self._filter(records, tags=tags, kind=kind, since=since, as_of=as_of,
                               include_expired=include_expired)
        if not terms:
            records.sort(key=lambda r: (r.get("updated_at", ""), r["id"]), reverse=True)
            return records[:limit]
        scored: list[tuple[float, dict[str, Any]]] = []
        for rec in records:
            sc = self._score(rec, terms)
            if sc > 0:
                scored.append((sc, rec))
        scored.sort(key=lambda item: (item[0], item[1].get("updated_at", ""), item[1]["id"]), reverse=True)
        out: list[dict[str, Any]] = []
        for sc, rec in scored[:limit]:
            r = dict(rec)
            r["score"] = round(float(sc), 3)
            r["excerpt"] = self._excerpt(r.get("content", ""), terms)
            out.append(r)
        return out

    def recent(self, limit: int = 20, project: str | None = None, tags: Any = None, kind: str = "",
               since: str = "", as_of: str = "", include_expired: bool = False) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit or 20), 100))
        records = [self._row_to_record(r) for r in self._visible_rows(project)]
        records = self._filter(records, tags=tags, kind=kind, since=since, as_of=as_of,
                               include_expired=include_expired)
        records.sort(key=lambda r: (r.get("pinned", False), r.get("updated_at", ""), r["id"]), reverse=True)
        return records[:limit]

    def update(self, entry_id: Any, content: str | None = None, summary: str | None = None,
               tags: Any = None, kind: str = "", importance: int = 0,
               pinned: bool | None = None, true_since: str | None = None,
               ttl_days: Any = None, project: str | None = None) -> dict[str, Any] | None:
        """Corrige une entrée visible par son id en conservant l'historique des versions."""
        eid = self._normalize_id(entry_id)
        cond, params = self._visibility(project)
        if pinned is not None and type(pinned) is not bool:
            raise ValueError("pinned doit être un booléen.")
        expires_at = _expiry_from_ttl(ttl_days)
        ts_norm = _parse_iso(true_since, "true_since") if (true_since or "").strip() else None
        if content is not None:
            content = content.strip()
            if not content:
                raise ValueError("Contenu vide.")
            if len(content) > MAX_CONTENT_CHARS:
                raise ValueError(f"Contenu trop long ({len(content)} > {MAX_CONTENT_CHARS} caractères).")
        if summary is not None and len(summary) > MAX_SUMMARY_CHARS:
            raise ValueError(f"Résumé trop long ({len(summary)} > {MAX_SUMMARY_CHARS} caractères).")
        raw_tags = ([tags] if isinstance(tags, str) else list(tags or [])) if tags is not None else []
        tags_list = _normalize_tags(tags if isinstance(tags, str) else raw_tags) if tags is not None else None
        checked_values = ([content] if content else []) + ([summary] if summary else []) + [
            *(str(tag) for tag in raw_tags), *(tags_list or [])
        ]
        for value in checked_values:
            if contains_secret(value) or _contains_personal_data(value):
                raise ValueError("Contenu refusé : possible secret ou donnée personnelle. La détection est imparfaite.")
        new_kind = (kind or "").strip().lower()
        if new_kind and new_kind not in KINDS:
            raise ValueError(f"kind invalide : {kind!r}")
        with self._tx() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(f"SELECT * FROM entries WHERE id = ? AND {cond}", [eid, *params]).fetchone()
            if row is None:
                return None
            old = self._row_to_record(row)
            old_payload = _unpack(row["payload"])
            history = list(old_payload.get("h", [])) if isinstance(old_payload.get("h"), list) else []
            history.append(_version_snapshot(old_payload))
            history = history[-MAX_HISTORY_VERSIONS:]
            now = now_utc()
            new_content = content if content is not None else old["content"]
            payload = _make_payload(
                content=new_content,
                summary=(summary.strip() if summary is not None else old["summary"]),
                tags=(_normalize_tags(list(old["tags"]) + tags_list) if tags_list is not None else old["tags"]),
                kind=(new_kind or old["kind"]),
                source=old["source"],
                importance=(max(1, min(int(importance), 5)) if importance else old["importance"]),
                created_at=old["created_at"], updated_at=now, key=old["key"],
                pinned=(old["pinned"] if pinned is None else pinned),
                expires_at=(old["expires_at"] if expires_at is None else expires_at),
                true_since=(old["true_since"] if ts_norm is None else ts_norm),
                history=history)
            blob, _, _ = _pack(payload)
            new_hash = hashlib.sha256(new_content.encode("utf-8")).hexdigest()
            con.execute("UPDATE entries SET payload = ?, content_hash = ?, updated_at = ? WHERE id = ?",
                        (blob, new_hash, now, eid))
            self._audit(con, "update", "updated", eid, row["scope"])
            return self._row_to_record(con.execute("SELECT * FROM entries WHERE id = ?", (eid,)).fetchone())

    def history(self, entry_id: Any, project: str | None = None) -> dict[str, Any] | None:
        """Renvoie l'entrée active et ses versions antérieures (de la plus ancienne à la plus récente)."""
        eid = self._normalize_id(entry_id)
        cond, params = self._visibility(project)
        with self._tx() as con:
            row = con.execute(f"SELECT * FROM entries WHERE id = ? AND {cond}", [eid, *params]).fetchone()
        if row is None:
            return None
        rec = self._row_to_record(row)
        payload = _unpack(row["payload"])
        versions = []
        raw_history = payload.get("h", [])
        if isinstance(raw_history, list):
            for snap in raw_history:
                if not isinstance(snap, dict):
                    continue
                versions.append({
                    "content": snap.get("c", ""), "summary": snap.get("s", ""),
                    "tags": list(snap.get("t", [])), "kind": snap.get("k", "note"),
                    "source": snap.get("sc", ""), "importance": int(snap.get("i", 3)),
                    "created_at": snap.get("cr", ""), "updated_at": snap.get("up", ""),
                    "key": snap.get("ky", ""), "pinned": bool(snap.get("p", False)),
                    "expires_at": snap.get("e", ""), "true_since": snap.get("ts", ""),
                })
        return {"entry": rec, "versions": versions}

    def related(self, entity: str, hops: int = 1, limit: int = 20,
                project: str | None = None) -> list[dict[str, Any]]:
        """Entrées reliées à une entité (tag, clé ou texte) par partage de tags."""
        token = _fold((entity or "").strip())
        if not token:
            raise ValueError("Entité requise.")
        if len(token) > 80:
            raise ValueError("Entité trop longue (80 caractères max).")
        hops = max(1, min(int(hops or 1), 3))
        limit = max(1, min(int(limit or 20), 20))
        records = [self._row_to_record(r) for r in self._visible_rows(project)]
        records = [r for r in records if not self._is_expired(r)]
        folded_tags = {r["id"]: [_fold(t) for t in r.get("tags", [])] for r in records}
        direct = set()
        for r in records:
            if (token in folded_tags[r["id"]] or _fold(r.get("key", "")) == token
                    or _fold(r.get("content", "")).find(token) >= 0):
                direct.add(r["id"])
                continue
        dist: dict[int, int] = {rid: 0 for rid in direct}
        shared: dict[int, set[str]] = {rid: set() for rid in direct}
        frontier = list(direct)
        for hop in range(1, hops + 1):
            next_frontier = []
            for rid in frontier:
                base = next(r for r in records if r["id"] == rid)
                base_tags = set(folded_tags[rid])
                if not base_tags:
                    continue
                for r in records:
                    if r["id"] in dist:
                        continue
                    common = base_tags & set(folded_tags[r["id"]])
                    if common:
                        dist[r["id"]] = hop
                        shared[r["id"]] = common
                        next_frontier.append(r["id"])
            frontier = next_frontier
            if not frontier:
                break
        out = []
        for r in records:
            if r["id"] not in dist:
                continue
            item = dict(r)
            item["hop"] = dist[r["id"]]
            item["shared_tags"] = sorted(shared.get(r["id"], set()))
            out.append(item)
        out.sort(key=lambda r: (r["hop"], r["id"]))
        return out[:limit]

    def forget(self, entry_id: Any, project: str | None = None, hard: bool = False) -> dict[str, Any]:
        eid = self._normalize_id(entry_id)
        cond, params = self._visibility(project)
        with self._tx() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(f"SELECT id, scope FROM entries WHERE id = ? AND {cond}", [eid, *params]).fetchone()
            if row is None:
                return {"forgotten": False, "id": eid, "reason": "introuvable ou hors périmètre"}
            if hard:
                con.execute("DELETE FROM entries WHERE id = ?", (eid,))
            else:
                con.execute("UPDATE entries SET active = 0, updated_at = ? WHERE id = ?", (now_utc(), eid))
            self._audit(con, "forget", "hard" if hard else "soft", eid, row["scope"])
        return {"forgotten": True, "id": eid, "ref": self._format_ref(eid), "hard": bool(hard)}

    def stats(self, project: str | None = None) -> dict[str, Any]:
        with self._tx() as con:
            total = con.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
            active = con.execute("SELECT COUNT(*) FROM entries WHERE active = 1").fetchone()[0]
            stored = con.execute("SELECT COALESCE(SUM(LENGTH(payload)), 0) FROM entries WHERE active = 1").fetchone()[0]
            rows = con.execute("SELECT * FROM entries WHERE active = 1").fetchall()
        visible = 0
        raw_json = 0
        payload_bytes = 0
        by_scope: dict[str, int] = {}
        by_kind: dict[str, int] = {}
        by_project: dict[str, int] = {}
        modes = {"raw": 0, "zlib": 0, "lzma": 0}
        for row in rows:
            blob = row["payload"] or b""
            payload_bytes += len(blob)
            modes[("raw", "zlib", "lzma")[blob[0] if blob else 0]] = modes.get(("raw", "zlib", "lzma")[blob[0] if blob else 0], 0) + 1
            try:
                p = _unpack(blob)
                raw_json += len(json.dumps(p, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            except Exception:
                pass
            rec = self._row_to_record(row)
            by_scope[rec["scope"]] = by_scope.get(rec["scope"], 0) + 1
            by_kind[rec["kind"]] = by_kind.get(rec["kind"], 0) + 1
            key = rec["project"] or "(global)"
            by_project[key] = by_project.get(key, 0) + 1
        cond, params = self._visibility(project)
        with self._tx() as con:
            visible = con.execute(f"SELECT COUNT(*) FROM entries WHERE {cond}", params).fetchone()[0]
        try:
            db_size = self.db_path.stat().st_size
            for suffix in ("-wal", "-shm"):
                extra = Path(str(self.db_path) + suffix)
                if extra.exists():
                    db_size += extra.stat().st_size
        except OSError:
            db_size = 0
        ratio = round((raw_json / payload_bytes), 2) if payload_bytes else 0.0
        return {
            "db_path": str(self.db_path), "db_size_bytes": db_size, "entries_total": total, "entries_active": active,
            "entries_visible": visible, "payload_bytes": payload_bytes, "json_uncompressed_bytes": raw_json,
            "compression_ratio": ratio, "modes": modes, "by_scope": by_scope, "by_kind": by_kind,
            "by_project": by_project, "default_project": self.default_project,
        }

    def compact(self) -> dict[str, Any]:
        """VACUUM et checkpoint ne sont pas transactionnels avec le journal d'audit."""
        with self._tx() as con:
            try:
                con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except Exception:
                pass
            con.execute("VACUUM")
            con.commit()
            integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        st = self.stats()
        st["integrity"] = integrity
        return st

    # ------------------------------------------------------------------ MOTD (message permanent)
    def get_motd(self) -> str:
        """Message permanent affiché en tête de chaque memory_context (surchargeable via la table meta)."""
        try:
            with self._tx() as con:
                row = con.execute("SELECT value FROM meta WHERE key = 'motd'").fetchone()
            value = (row["value"] if row is not None else "") or ""
            return value.strip() or DEFAULT_MOTD
        except Exception:
            return DEFAULT_MOTD

    def set_motd(self, text: str) -> str:
        """Remplace le MOTD (texte vide = retour au MOTD par défaut)."""
        value = (text or "").strip()
        if len(value) > 1000:
            raise ValueError("MOTD trop long (1000 caractères max).")
        with self._tx() as con:
            con.execute("BEGIN IMMEDIATE")
            if value:
                con.execute(
                    "INSERT INTO meta(key, value) VALUES('motd', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (value,),
                )
            else:
                con.execute("DELETE FROM meta WHERE key = 'motd'")
            self._audit(con, "set_motd", "updated" if value else "reset")
        return value or DEFAULT_MOTD

    def context(self, query: str = "", project: str | None = None, limit: int = 8, max_chars: int = 4000) -> str:
        """Bloc markdown compact prêt à être injecté dans un prompt d'agent (MOTD toujours en tête)."""
        limit = max(1, min(int(limit or 8), 30))
        max_chars = max(300, min(int(max_chars or 4000), 16000))
        motd = self.get_motd()
        lines = ["## MOTD — consigne permanente", motd, ""]
        items = self.search(query, project=project, limit=limit) if (query or "").strip() else self.recent(limit=limit, project=project)
        if not items:
            return "\n".join(lines + ["Aucune mémoire partagée pertinente pour cette requête."])
        lines.append("## Mémoire partagée (extraits — à vérifier, peut être ancien/obsolète)")
        total = sum(len(line) + 1 for line in lines)
        for rec in items:
            meta = [rec["ref"], rec["scope"], rec.get("project") or "global", rec.get("updated_at", "")[:10], rec.get("kind", "note")]
            if rec.get("tags"):
                meta.append("tags:" + ",".join(rec["tags"]))
            content = rec.get("content", "")
            header = "- [" + " · ".join(meta) + "] "
            line = header + content.replace("\r", "").strip()
            if len(line) > 700:
                line = line[:700].rstrip() + "…"
            if total + len(line) + 1 > max_chars:
                remaining = max_chars - total - 40
                if remaining > 80:
                    lines.append(line[:remaining].rstrip() + "…")
                break
            lines.append(line)
            total += len(line) + 1
        return "\n".join(lines)

    def export_entries(self, project: str | None = None) -> list[dict[str, Any]]:
        return [self._row_to_record(r) for r in self._visible_rows(project)]

    def export_all(self) -> list[dict[str, Any]]:
        with self._tx() as con:
            rows = con.execute("SELECT * FROM entries WHERE active = 1 ORDER BY id").fetchall()
        return [self._row_to_record(r) for r in rows]
