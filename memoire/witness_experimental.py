"""Experimental protocol test only; not connected to the application.

Separate processes/files on one host do NOT provide independent trust domains,
rollback-resistant storage, or protection against a privileged local attacker.
SQLite, IPC, key provisioning and recovery are not production hardened.
The witness accepts an opaque next digest: CAS does NOT prove that an audit
log was extended. It does not validate canonical events or actor signatures.
Only synthetic 32-byte digests may be supplied; never pass user content or keys
for persistence. A lost response after a committed append requires recovery,
which this deliberately fail-closed prototype does not implement.
"""
import json
import os
import re
import secrets
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidSignature


GENESIS = "0" * 64
_HEX = re.compile(r"[0-9a-f]{64}\Z")


class WitnessError(Exception):
    """Untrusted, stale, unavailable or invalid witness."""


def _encoded(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sign(key, body):
    return {"body": body, "signature": key.sign(_encoded(body))}


def _verify(key, message):
    try:
        if set(message) != {"body", "signature"} or not isinstance(message["body"], dict):
            raise ValueError()
        key.verify(message["signature"], _encoded(message["body"]))
        return message["body"]
    except (InvalidSignature, TypeError, ValueError, KeyError, AttributeError) as exc:
        raise WitnessError("invalid signature or message") from exc


def _digest(value):
    if not isinstance(value, str) or not _HEX.fullmatch(value):
        raise WitnessError("expected a 32-byte lowercase hex digest")
    return value


def _open(path):
    path = Path(path)
    if not path.is_absolute():
        raise WitnessError("explicit absolute database path required")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise WitnessError("database must be a regular file with mode 0600")
    finally:
        os.close(fd)
    return sqlite3.connect(str(path), timeout=5, isolation_level=None)


def _initialize(path, witness):
    with closing(_open(path)) as db:
        db.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, digest TEXT NOT NULL)")
        db.execute("INSERT OR IGNORE INTO state VALUES (1, 0, ?)", (GENESIS,))
        if witness:
            db.execute("CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY)")


def _state(db):
    row = db.execute("SELECT version, digest FROM state WHERE id=1").fetchone()
    if row is None or type(row[0]) is not int or row[0] < 0:
        raise WitnessError("invalid stored state")
    return row[0], _digest(row[1])


class SyntheticWitness:
    """In-process service; caller controls transport, identities and test keys."""

    def __init__(self, path, witness_id, private_key, clients):
        self.path, self.witness_id, self.private_key = path, witness_id, private_key
        self.clients = dict(clients)  # client ID -> pinned Ed25519 public key
        _initialize(path, True)

    def exchange(self, message):
        try:
            body = message["body"]
            key = self.clients[body["client"]]
            body = _verify(key, message)
            if set(body) != {"protocol", "client", "witness", "nonce", "version", "previous", "next"}:
                raise WitnessError("invalid request fields")
            if body["protocol"] != "witness-experimental-v1" or body["witness"] != self.witness_id:
                raise WitnessError("wrong witness or protocol")
            _digest(body["nonce"])
            _digest(body["previous"])
            _digest(body["next"])
            if type(body["version"]) is not int or body["version"] < 0:
                raise WitnessError("invalid version")
            with closing(_open(self.path)) as db:
                db.execute("BEGIN IMMEDIATE")
                if _state(db) != (body["version"], body["previous"]):
                    raise WitnessError("stale or conflicting state")
                try:
                    db.execute("INSERT INTO nonces VALUES (?)", (body["nonce"],))
                except sqlite3.IntegrityError as exc:
                    raise WitnessError("replayed request") from exc
                db.execute("UPDATE state SET version=?, digest=? WHERE id=1",
                           (body["version"] + 1, body["next"]))
                response = _sign(self.private_key, {
                    "protocol": body["protocol"], "client": body["client"],
                    "witness": self.witness_id, "nonce": body["nonce"],
                    "version": body["version"] + 1, "digest": body["next"],
                    "previous": body["previous"],
                })
                db.commit()
                return response
        except WitnessError:
            raise
        except (KeyError, TypeError, sqlite3.Error, OSError) as exc:
            raise WitnessError("witness rejected request") from exc


class WitnessClient:
    """Client with its own local monotone state and pinned witness public key."""

    def __init__(self, path, client_id, private_key, witness_id, witness_key, exchange):
        self.path, self.client_id, self.private_key = path, client_id, private_key
        self.witness_id, self.witness_key, self.exchange = witness_id, witness_key, exchange
        _initialize(path, False)

    def append(self, previous, version, next_digest):
        _digest(previous)
        _digest(next_digest)
        if type(version) is not int or version < 0:
            raise WitnessError("invalid version")
        try:
            with closing(_open(self.path)) as db:
                db.execute("BEGIN IMMEDIATE")
                if _state(db) != (version, previous):
                    raise WitnessError("stale client state")
                nonce = secrets.token_hex(32)
                body = {"protocol": "witness-experimental-v1", "client": self.client_id,
                        "witness": self.witness_id, "nonce": nonce, "version": version,
                        "previous": previous, "next": next_digest}
                response = _verify(self.witness_key, self.exchange(_sign(self.private_key, body)))
                expected = {"protocol": body["protocol"], "client": self.client_id,
                            "witness": self.witness_id, "nonce": nonce,
                            "version": version + 1, "digest": next_digest, "previous": previous}
                if response != expected:
                    raise WitnessError("stale or substituted response")
                db.execute("UPDATE state SET version=?, digest=? WHERE id=1", (version + 1, next_digest))
                db.commit()
                return version + 1, next_digest
        except WitnessError:
            raise
        except Exception as exc:
            raise WitnessError("witness unavailable or invalid") from exc
