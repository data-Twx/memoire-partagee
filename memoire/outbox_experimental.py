"""Synthetic outbox experiment, NOT production and NOT connected to MCP.

Only disposable databases, generated keys and fictitious operations are allowed.
A second process on one machine is not an independent witness; rollback of its
storage is not prevented. Real identity, key management, a user-facing pending
view, system recovery and operational security remain unresolved.
"""
import json
import sqlite3
from contextlib import closing

from memoire import witness_chain_experimental as chain


class Uncertain(chain.WitnessError):
    """Transport failed: the witness may have committed; retry the same outbox."""


def _encoded(value):
    return chain.canonical(value).decode("ascii")


def _decode(value):
    obj = json.loads(value)
    if _encoded(obj) != value:
        raise chain.WitnessError("noncanonical stored proof")
    return obj


def _fault(hook, stage):
    if hook is not None:
        hook(stage)


class OutboxWitness:
    """A pinned actor and persistent idempotent signed witness journal."""

    def __init__(self, path, actor_public, witness_private, hook=None):
        self.path = path
        self.actor_public = actor_public
        self.witness_private = witness_private
        self.hook = hook
        chain.initialize(path, True)

    def exchange(self, event):
        body = chain.verify(self.actor_public, event)
        chain.check_event(body)
        digest = chain.next_digest(event)
        encoded = _encoded(event)
        with closing(chain.open_db(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            prefix = chain._verify_journal_in_transaction(
                db, self.actor_public, self.witness_private.public_key())
            existing = db.execute(
                "SELECT event,signature FROM receipts WHERE nonce=?", (body["nonce"],)
            ).fetchone()
            if existing is not None:
                if existing[0] != encoded:
                    raise chain.WitnessError("request ID reused with different event")
                return {"body": chain.receipt_body(body, digest), "signature": existing[1]}
            if prefix != (body["sequence"] - 1, body["previous"]):
                raise chain.WitnessError("fork or stale state")
            receipt = chain.sign(self.witness_private, chain.receipt_body(body, digest))
            db.execute("INSERT INTO receipts VALUES (?,?,?,?,?)",
                       (body["nonce"], body["sequence"], digest, receipt["signature"], encoded))
            db.execute("UPDATE state SET sequence=?, digest=? WHERE id=1",
                       (body["sequence"], digest))
            _fault(self.hook, "before_witness_commit")
            db.commit()
            _fault(self.hook, "after_witness_commit")
            return receipt


class OutboxClient:
    """Single in-flight synthetic append; never holds a DB transaction over IPC."""

    def __init__(self, path, actor_private, witness_public, exchange):
        self.path, self.actor_private = path, actor_private
        self.witness_public, self.exchange = witness_public, exchange
        chain.initialize(path, False)
        with closing(chain.open_db(path)) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS effects (id TEXT PRIMARY KEY, action TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS outbox "
                       "(id TEXT PRIMARY KEY, event TEXT NOT NULL, status TEXT NOT NULL "
                       "CHECK(status IN ('pending','confirmed')), receipt TEXT)")
            db.commit()

    def _check(self, db):
        prefix = chain._verify_journal_in_transaction(
            db, self.actor_private.public_key(), self.witness_public)
        rows = db.execute("SELECT id,event,status,receipt FROM outbox").fetchall()
        effects = dict(db.execute("SELECT id,action FROM effects"))
        if set(effects) != {row[0] for row in rows}:
            raise chain.WitnessError("effects and outbox differ")
        pending = []
        confirmed = set()
        for request_id, encoded, status, saved_receipt in rows:
            event = _decode(encoded)
            body = chain.verify(self.actor_private.public_key(), event)
            chain.check_event(body)
            if request_id != body["nonce"] or effects[request_id] != body["action"]:
                raise chain.WitnessError("outbox ID or synthetic effect differs")
            if status == "pending":
                if saved_receipt is not None or (body["sequence"] - 1, body["previous"]) != prefix:
                    raise chain.WitnessError("invalid pending event")
                pending.append(event)
            elif status == "confirmed":
                receipt = _decode(saved_receipt)
                if chain.verify(self.witness_public, receipt) != chain.receipt_body(body, chain.next_digest(event)):
                    raise chain.WitnessError("invalid saved receipt")
                stored = db.execute("SELECT event,signature FROM receipts WHERE nonce=?", (request_id,)).fetchone()
                if stored != (encoded, receipt["signature"]):
                    raise chain.WitnessError("confirmed proof differs from journal")
                confirmed.add(request_id)
            else:
                raise chain.WitnessError("invalid outbox status")
        journal_ids = {r[0] for r in db.execute("SELECT nonce FROM receipts")}
        if confirmed != journal_ids or len(pending) > 1:
            raise chain.WitnessError("invalid outbox journal")
        return prefix, pending

    def append(self, request_id, *, action=chain.ACTION, hook=None, expected_event=None):
        """Apply one of two fixed synthetic operations, keyed before entry by caller.

        Persist the random 32-byte hex ID before invoking this method. The
        operation has no caller-provided payload; expected_event permits callers
        holding a proof to detect contradictory reuse.
        """
        if not chain.valid_hex(request_id):
            raise chain.WitnessError("invalid request ID")
        if action not in (chain.ACTION, chain.ALT_ACTION):
            raise chain.WitnessError("invalid synthetic action")
        with closing(chain.open_db(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            (sequence, previous), pending = self._check(db)
            row = db.execute("SELECT event,status,receipt FROM outbox WHERE id=?",
                             (request_id,)).fetchone()
            if row is not None:
                event = _decode(row[0])
                if event["body"]["action"] != action:
                    raise chain.WitnessError("request ID reused with different action")
                if expected_event is not None and expected_event != event:
                    raise chain.WitnessError("request ID reused with different event")
                if row[1] == "confirmed":
                    return _decode(row[2])
            else:
                if pending:
                    raise chain.WitnessError("pending operation blocks new mutations")
                body = {"domain": chain.DOMAIN, "version": chain.VERSION, "db": chain.DB_ID,
                        "actor": chain.ACTOR, "action": action, "sequence": sequence + 1,
                        "previous": previous, "nonce": request_id}
                event = chain.sign(self.actor_private, body)
                if expected_event is not None and expected_event != event:
                    raise chain.WitnessError("request ID reused with different event")
                db.execute("INSERT INTO effects VALUES (?,?)", (request_id, action))
                db.execute("INSERT INTO outbox VALUES (?,?, 'pending', NULL)",
                           (request_id, _encoded(event)))
                _fault(hook, "before_local_commit")
                db.commit()
                _fault(hook, "after_local_commit")
        return self.resume(hook, request_id=request_id)

    def pending(self):
        with closing(chain.open_db(self.path)) as db:
            db.execute("BEGIN")
            return self._check(db)[1]

    def lookup(self, request_id, expected_event=None):
        """Recover status and receipt by ID; optionally reject contradictory content."""
        with closing(chain.open_db(self.path)) as db:
            db.execute("BEGIN")
            self._check(db)
            row = db.execute("SELECT event,status,receipt FROM outbox WHERE id=?",
                             (request_id,)).fetchone()
            if row is None:
                return None
            event = _decode(row[0])
            if expected_event is not None and event != expected_event:
                raise chain.WitnessError("request ID reused with different event")
            return {"id": request_id, "event": event, "status": row[1],
                    "outcome": "uncertain" if row[1] == "pending" else "confirmed",
                    "receipt": _decode(row[2]) if row[2] is not None else None}

    def resume(self, hook=None, request_id=None):
        if request_id is not None:
            target = self.lookup(request_id)
            if target is None:
                raise chain.WitnessError("unknown request ID")
            if target["status"] == "confirmed":
                return target["receipt"]
            event = target["event"]
        else:
            pending = self.pending()
            if not pending:
                return None
            event = pending[0]
        body = event["body"]
        _fault(hook, "before_send")
        try:
            receipt = self.exchange(event)
        except Exception as exc:
            raise Uncertain("witness outcome unknown; retry pending event") from exc
        _fault(hook, "after_receive")
        try:
            if chain.verify(self.witness_public, receipt) != chain.receipt_body(body, chain.next_digest(event)):
                raise chain.WitnessError("substituted receipt")
        except Exception as exc:
            raise Uncertain("invalid witness response; outcome unknown") from exc
        with closing(chain.open_db(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            _, current = self._check(db)
            existing = db.execute("SELECT event,receipt FROM outbox WHERE id=? AND status='confirmed'",
                                  (body["nonce"],)).fetchone()
            if existing is not None:
                if existing != (_encoded(event), _encoded(receipt)):
                    raise chain.WitnessError("concurrent confirmation differs")
            else:
                if not current or current[0] != event:
                    raise chain.WitnessError("pending event changed")
                digest = chain.next_digest(event)
                db.execute("INSERT INTO receipts VALUES (?,?,?,?,?)",
                           (body["nonce"], body["sequence"], digest, receipt["signature"], _encoded(event)))
                db.execute("UPDATE state SET sequence=?,digest=? WHERE id=1", (body["sequence"], digest))
                db.execute("UPDATE outbox SET status='confirmed',receipt=? WHERE id=?",
                           (_encoded(receipt), body["nonce"]))
            _fault(hook, "before_confirmation_commit")
            db.commit()
        _fault(hook, "after_confirmation")
        return receipt
