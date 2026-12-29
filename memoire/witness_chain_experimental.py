"""Synthetic research prototype only, not integrated and not production security.

Separate processes on the same host are not independent trust domains. Rollback
of both local and witness storage defeats this experiment. Key provisioning,
availability, idempotence and recovery after a lost response are unresolved.
Never use real identities, client data, databases or persistent private keys.
"""
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidSignature

DOMAIN = "synthetic-witness-chain"
DB_ID = "synthetic-db-1"
ACTOR = "synthetic-actor-1"
ACTION = "synthetic-append"
ALT_ACTION = "synthetic-alternate"
VERSION = 1
GENESIS = "0" * 64
HEX = re.compile(r"[0-9a-f]{64}\Z")


class WitnessError(Exception):
    """Malformed, unavailable, stale or untrusted witness exchange."""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sign(key, body):
    return {"body": body, "signature": key.sign(canonical(body)).hex()}


def verify(key, message):
    try:
        if type(message) is not dict or set(message) != {"body", "signature"} or type(message["body"]) is not dict:
            raise ValueError()
        signature = message["signature"]
        if type(signature) is not str or len(signature) != 128 or signature != signature.lower():
            raise ValueError()
        key.verify(bytes.fromhex(signature), canonical(message["body"]))
        return message["body"]
    except (ValueError, TypeError, KeyError, InvalidSignature, AttributeError) as exc:
        raise WitnessError("invalid signature or envelope") from exc


def valid_hex(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def next_digest(message):
    # The complete signed event, including its signature, is committed.
    return hashlib.sha256(bytes.fromhex(message["body"]["previous"]) + canonical(message)).hexdigest()


def open_db(path):
    path = Path(path)
    if not path.is_absolute():
        raise WitnessError("absolute synthetic database path required")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise WitnessError("database must be a regular 0600 file")
    finally:
        os.close(fd)
    return sqlite3.connect(str(path), isolation_level=None, timeout=5)


def initialize(path, witness):
    with closing(open_db(path)) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1), sequence INTEGER NOT NULL, digest TEXT NOT NULL)")
        db.execute("INSERT OR IGNORE INTO state VALUES (1, 0, ?)", (GENESIS,))
        db.execute("CREATE TABLE IF NOT EXISTS receipts (nonce TEXT PRIMARY KEY, sequence INTEGER NOT NULL, digest TEXT NOT NULL, signature TEXT NOT NULL, event TEXT NOT NULL)")
        db.commit()


def state(db):
    row = db.execute("SELECT sequence,digest FROM state WHERE id=1").fetchone()
    if row is None or type(row[0]) is not int or row[0] < 0 or not valid_hex(row[1]):
        raise WitnessError("invalid state")
    return row


def check_event(body):
    if set(body) != {"domain", "version", "db", "actor", "sequence", "previous", "action", "nonce"}:
        raise WitnessError("invalid event fields")
    if ((body["domain"], body["db"], body["actor"]) != (DOMAIN, DB_ID, ACTOR)
            or body["action"] not in (ACTION, ALT_ACTION)):
        raise WitnessError("wrong synthetic context")
    if type(body["version"]) is not int or body["version"] != VERSION:
        raise WitnessError("invalid protocol version")
    if type(body["sequence"]) is not int or body["sequence"] < 1:
        raise WitnessError("invalid sequence")
    if not valid_hex(body["previous"]) or not valid_hex(body["nonce"]):
        raise WitnessError("invalid digest or nonce")


def receipt_body(body, digest):
    return {"domain": DOMAIN, "version": VERSION, "db": DB_ID, "actor": ACTOR,
            "sequence": body["sequence"], "nonce": body["nonce"], "digest": digest}


def _verify_journal_in_transaction(db, actor_public, witness_public):
    rows = db.execute("SELECT nonce,sequence,digest,signature,event FROM receipts ORDER BY sequence")
    previous = GENESIS
    nonces = set()
    count = 0
    for count, (nonce, sequence, digest, signature, encoded) in enumerate(rows, 1):
        event = json.loads(encoded)
        if canonical(event).decode("ascii") != encoded:
            raise WitnessError("noncanonical event")
        body = verify(actor_public, event)
        check_event(body)
        if (sequence != count or body["sequence"] != sequence or body["previous"] != previous
                or body["nonce"] != nonce or nonce in nonces or digest != next_digest(event)):
            raise WitnessError("invalid journal chain")
        verify(witness_public, {"body": receipt_body(body, digest), "signature": signature})
        nonces.add(nonce)
        previous = digest
    if state(db) != (count, previous):
        raise WitnessError("journal and state differ")
    return count, previous


def verify_journal(path, actor_public, witness_public):
    """Recheck synthetic proofs without creating the file, using a read-only connection."""
    try:
        path = Path(path)
        if not path.is_absolute():
            raise WitnessError("absolute synthetic database path required")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
                raise WitnessError("database must be a regular 0600 file")
        finally:
            os.close(fd)
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
            db.execute("BEGIN")
            return _verify_journal_in_transaction(db, actor_public, witness_public)
    except WitnessError:
        raise
    except (sqlite3.Error, OSError, ValueError, TypeError, KeyError) as exc:
        raise WitnessError("invalid journal") from exc


class SyntheticWitness:
    def __init__(self, path, actor_public, witness_private):
        self.path, self.actor_public, self.witness_private = path, actor_public, witness_private
        try:
            initialize(path, True)
        except WitnessError:
            raise
        except (OSError, sqlite3.Error) as exc:
            raise WitnessError("witness initialization failed") from exc

    def exchange(self, message):
        try:
            body = verify(self.actor_public, message)
            check_event(body)
            digest = next_digest(message)
            with closing(open_db(self.path)) as db:
                db.execute("BEGIN IMMEDIATE")
                prefix = _verify_journal_in_transaction(db, self.actor_public, self.witness_private.public_key())
                if prefix != (body["sequence"] - 1, body["previous"]):
                    raise WitnessError("fork or stale state")
                receipt = sign(self.witness_private, receipt_body(body, digest))
                db.execute("INSERT INTO receipts VALUES (?,?,?,?,?)",
                           (body["nonce"], body["sequence"], digest, receipt["signature"], canonical(message).decode("ascii")))
                db.execute("UPDATE state SET sequence=?, digest=? WHERE id=1", (body["sequence"], digest))
                db.commit()
                return receipt
        except WitnessError:
            raise
        except (sqlite3.Error, OSError, TypeError, ValueError) as exc:
            raise WitnessError("witness rejected event") from exc


class SyntheticClient:
    def __init__(self, path, actor_private, witness_public, exchange):
        self.path, self.actor_private = path, actor_private
        self.witness_public, self.exchange = witness_public, exchange
        try:
            initialize(path, False)
        except WitnessError:
            raise
        except (OSError, sqlite3.Error) as exc:
            raise WitnessError("client initialization failed") from exc

    def append(self, sequence, previous):
        try:
            with closing(open_db(self.path)) as db:
                db.execute("BEGIN IMMEDIATE")
                if (type(sequence) is not int or sequence < 1 or not valid_hex(previous)
                        or _verify_journal_in_transaction(db, self.actor_private.public_key(),
                                                          self.witness_public) != (sequence - 1, previous)):
                    raise WitnessError("stale local state")
                body = {"domain": DOMAIN, "version": VERSION, "db": DB_ID, "actor": ACTOR,
                        "sequence": sequence, "previous": previous, "action": ACTION,
                        "nonce": secrets.token_hex(32)}
                event = sign(self.actor_private, body)
                digest = next_digest(event)
                response = self.exchange(event)
                receipt = verify(self.witness_public, response)
                if receipt != receipt_body(body, digest):
                    raise WitnessError("substituted receipt")
                db.execute("INSERT INTO receipts VALUES (?,?,?,?,?)",
                           (body["nonce"], sequence, digest, response["signature"],
                            canonical(event).decode("ascii")))
                db.execute("UPDATE state SET sequence=?, digest=? WHERE id=1", (sequence, digest))
                db.commit()
                return sequence, digest
        except WitnessError:
            raise
        except Exception as exc:
            raise WitnessError("witness unavailable or invalid") from exc
