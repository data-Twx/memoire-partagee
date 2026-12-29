"""Synthetic SQLite witness experiment, NOT a production trust boundary.

The test keys are public fixtures. The caller must provide an isolated temporary
directory and a separately controlled guardian. No network service is exposed.
An independent/durable guardian is NOT guaranteed by this simulation. Guardian
advance precedes the SQLite commit: interruption between them fails closed and
requires external investigation, not automatic repair. Restart replay is only
supported after both commits succeeded. Single witness process only.
Even a valid signed challenge cannot prove freshness if the guardian itself
has been rolled back. This model cannot detect rollback of its whole trust root.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import tempfile
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ACTOR = "synthetic-actor"
DATABASE = "synthetic-db"
AUDIENCE = "synthetic-witness"
ACTION = "append"
DATA = "synthetic"
IDS = frozenset({"synthetic-1", "synthetic-2"})
GENESIS = "0" * 64
FILENAME = "synthetic-witness.sqlite3"

# Public, deterministic fixtures; never use with real identities or secrets.
ACTOR_KEY = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
WITNESS_KEY = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
ACTOR_PUBLIC = ACTOR_KEY.public_key()
WITNESS_PUBLIC = WITNESS_KEY.public_key()


class GuardianInterface(Protocol):
    """Synthetic reference contract; implementations must fail closed on errors."""

    def get(self) -> tuple[int, str]:
        """Return the authenticated reference state."""
        ...

    def advance(self, old: tuple[int, str], new: tuple[int, str]) -> bool:
        """Atomically compare the old state and advance to the new state."""
        ...


def _fixture_path(directory):
    root = Path(directory)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise ValueError("private synthetic temporary directory required")
    root = root.resolve()
    temp_root = Path(tempfile.gettempdir()).resolve()
    if (root == temp_root or not root.is_relative_to(temp_root)
            or root.stat().st_mode & 0o077
            or (os.name == "posix" and root.stat().st_uid != os.geteuid())):
        raise ValueError("private synthetic temporary directory required")
    return root / FILENAME


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sign(key, kind, value):
    return key.sign(canonical([kind, value])).hex()


def verify(key, kind, value, signature):
    try:
        key.verify(bytes.fromhex(signature), canonical([kind, value]))
    except Exception as exc:
        raise ValueError("invalid signature") from exc


def event(proof):
    return hashlib.sha256(canonical(["synthetic-event-v2", proof])).hexdigest()


def validate_operation(op):
    expected = {"actor", "db", "action", "id", "version", "head", "audience", "data"}
    data = op.get("data") if type(op) is dict else None
    prefix = "synthetic-outbox-event-v1:"
    valid_data = (data == DATA or (
        type(data) is str and data.startswith(prefix)
        and len(data) == len(prefix) + 64
        and all(c in "0123456789abcdef" for c in data[len(prefix):])
    ))
    if (type(op) is not dict or set(op) != expected or op["actor"] != ACTOR
            or op["db"] != DATABASE or op["action"] != ACTION
            or op["audience"] != AUDIENCE or type(op["id"]) is not str
            or op["id"] not in IDS or not valid_data or type(op["data"]) is not str
            or type(op["version"]) is not int or not 0 <= op["version"] <= 2
            or type(op["head"]) is not str or len(op["head"]) != 64
            or any(c not in "0123456789abcdef" for c in op["head"])):
        raise ValueError("invalid synthetic operation")


def validate_challenge(challenge):
    try:
        body = challenge["body"]
        if (type(challenge) is not dict or set(challenge) != {"body", "signature"}
                or type(body) is not dict or set(body) != {"nonce", "audience"}
                or body["audience"] != AUDIENCE or type(body["nonce"]) is not str
                or len(body["nonce"]) != 64
                or any(c not in "0123456789abcdef" for c in body["nonce"])):
            raise ValueError("invalid challenge")
        verify(WITNESS_PUBLIC, "challenge-v1", body, challenge["signature"])
    except (KeyError, TypeError) as exc:
        raise ValueError("invalid challenge") from exc


def actor_proof(challenge, operation):
    validate_challenge(challenge)
    validate_operation(operation)
    payload = {"challenge": challenge, "operation": operation}
    return {"payload": payload, "signature": sign(ACTOR_KEY, "actor-v1", payload)}


def validate_proof(proof):
    if type(proof) is not dict or set(proof) != {"payload", "signature"}:
        raise ValueError("invalid actor proof")
    payload = proof["payload"]
    if type(payload) is not dict or set(payload) != {"challenge", "operation"}:
        raise ValueError("invalid actor payload")
    validate_challenge(payload["challenge"])
    validate_operation(payload["operation"])
    verify(ACTOR_PUBLIC, "actor-v1", payload, proof["signature"])
    return payload


class Witness:
    """Guardian must atomically compare-and-advance; its IPC must have a timeout."""

    @classmethod
    def create(cls, directory, guardian: GuardianInterface):
        """Create a new fixture DB only; never initialize an existing file."""
        path = _fixture_path(directory)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        db = sqlite3.connect(path)
        try:
            db.executescript("""
                CREATE TABLE state (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                                    version INTEGER NOT NULL, head TEXT NOT NULL);
                CREATE TABLE receipts (id TEXT PRIMARY KEY, operation TEXT NOT NULL,
                                       receipt TEXT NOT NULL);
            """)
            db.execute("INSERT INTO state VALUES (1, 0, ?)", (GENESIS,))
            db.commit()
        finally:
            db.close()
        return cls(directory, guardian)

    def __init__(self, directory, guardian: GuardianInterface):
        path = _fixture_path(directory)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise RuntimeError("fixture database must be a regular 0600 file")
        self.db = sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)
        self.guardian = guardian
        self.challenges = set()
        self.poisoned = False
        try:
            self._check()
        except Exception:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def _state(self):
        try:
            row = self.db.execute("SELECT version, head FROM state WHERE singleton=1").fetchone()
            if row is None:
                raise ValueError("missing state")
            return tuple(row)
        except Exception as exc:
            raise RuntimeError("invalid witness database") from exc

    def _check(self):
        if self.poisoned:
            raise RuntimeError("unknown commit outcome")
        state = self._state()
        self._check_history(state)
        try:
            floor = self.guardian.get()
        except Exception as exc:
            raise RuntimeError("guardian unavailable") from exc
        if floor != state:
            raise RuntimeError("guardian/witness divergence")
        return state

    def _check_history(self, state):
        """Verify every persisted signature and every link, including the tip."""
        try:
            rows = self.db.execute("SELECT id, operation, receipt FROM receipts LIMIT 3").fetchall()
            if len(rows) > len(IDS):
                raise ValueError("too many events")
            history = []
            for entry_id, operation_json, receipt_json in rows:
                receipt = json.loads(receipt_json)
                if type(receipt) is not dict or set(receipt) != {"body", "signature"}:
                    raise ValueError("invalid receipt")
                body = receipt["body"]
                if type(body) is not dict or set(body) != {"proof", "version", "head"}:
                    raise ValueError("invalid receipt body")
                verify(WITNESS_PUBLIC, "receipt-v1", body, receipt["signature"])
                proof = body["proof"]
                op = validate_proof(proof)["operation"]
                if entry_id != op["id"] or operation_json != canonical(op).decode():
                    raise ValueError("operation mismatch")
                if type(body["version"]) is not int or body["version"] != op["version"] + 1:
                    raise ValueError("invalid receipt version")
                if body["head"] != event(proof):
                    raise ValueError("invalid receipt head")
                history.append((op["version"], op["head"], body["head"]))
            current = (0, GENESIS)
            for version, parent, head in sorted(history):
                if (version, parent) != current:
                    raise ValueError("broken chain")
                current = (version + 1, head)
            if current != state:
                raise ValueError("history/state mismatch")
        except Exception as exc:
            raise RuntimeError("invalid witness history") from exc

    def challenge(self):
        self._check()
        nonce = secrets.token_hex(32)
        # This single-client experiment permits only one outstanding challenge.
        self.challenges.clear()
        self.challenges.add(nonce)
        body = {"nonce": nonce, "audience": AUDIENCE}
        return {"body": body, "signature": sign(WITNESS_KEY, "challenge-v1", body)}

    def submit(self, proof):
        state = self._check()
        payload = validate_proof(proof)
        challenge = payload["challenge"]
        body = challenge["body"]
        nonce = body["nonce"]
        if nonce not in self.challenges:
            raise ValueError("stale challenge")
        self.challenges.remove(nonce)
        op = payload["operation"]
        encoded = canonical(op).decode()
        previous = self.db.execute("SELECT operation, receipt FROM receipts WHERE id=?",
                                   (op["id"],)).fetchone()
        if previous is not None:
            if previous[0] != encoded:
                raise ValueError("conflicting operation id")
            self._check()
            return json.loads(previous[1])
        if (op["version"], op["head"]) != state:
            raise ValueError("stale head")
        new = (op["version"] + 1, event(proof))
        receipt_body = {"proof": copy.deepcopy(proof), "version": new[0], "head": new[1]}
        receipt = {"body": receipt_body, "signature": sign(WITNESS_KEY, "receipt-v1", receipt_body)}
        try:
            # Unknown or partial outcomes cannot be repaired automatically.
            if self.guardian.advance(state, new) is not True:
                raise RuntimeError("guardian rejected advance")
            with self.db:
                self.db.execute("INSERT INTO receipts VALUES (?, ?, ?)",
                                (op["id"], encoded, canonical(receipt).decode()))
                self.db.execute("UPDATE state SET version=?, head=? WHERE singleton=1", new)
            self._check()
        except Exception as exc:
            self.poisoned = True
            raise RuntimeError("commit outcome unknown or divergent") from exc
        return copy.deepcopy(receipt)
