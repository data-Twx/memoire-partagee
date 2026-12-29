"""Synthetic trust/outbox exchange, strictly not for production.

The exchange composes the existing experimental witnesses. A separate
synthetic MCP adapter below re-verifies the guardian and both histories
before it reports a trust-verified confirmation; an outbox-local
``confirmed`` cache alone is never presented that way. Exactly one process
may access the witnesses, and at most two events are supported. Guardian/
witness partial commits fail closed and need investigation; no distributed
atomicity.

All keys and identities are synthetic. A test key is not an MCP client identity;
processes on one host do not form independent trust domains, and simultaneous
rollback of a trust root and its copies cannot be detected here.
"""
import hashlib
import json
import os
import tempfile
import threading
from contextlib import closing
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from memoire import trust_interface_experimental as trust
from memoire import witness_chain_experimental as chain
from memoire.outbox_experimental import OutboxClient, OutboxWitness, Uncertain


def event_commitment(event):
    """Commit to the entire signed event, not an unverified caller digest."""
    return hashlib.sha256(
        chain.canonical(["synthetic-outbox-event-binding-v1", event])
    ).hexdigest()


def verify_bound_evidence(event, actor_public, receipt):
    """Verify signatures and require an explicit event binding in trust proof.

    The trust operation uses the sequence's fixed fixture ID and a commitment
    in data. This routine makes no state changes and cannot establish chain extension,
    guardian state, or an outbox receipt. A locally confirmed outbox result
    alone is not a presently verified trust status.
    """
    try:
        body = chain.verify(actor_public, event)
        chain.check_event(body)
        if type(receipt) is not dict or set(receipt) != {"body", "signature"}:
            raise ValueError("invalid trust receipt")
        signed = receipt["body"]
        if type(signed) is not dict or set(signed) != {"proof", "version", "head"}:
            raise ValueError("invalid trust receipt body")
        trust.verify(trust.WITNESS_PUBLIC, "receipt-v1", signed, receipt["signature"])
        operation = trust.validate_proof(signed["proof"])["operation"]
        if (type(signed["version"]) is not int
                or signed["version"] != operation["version"] + 1
                or signed["head"] != trust.event(signed["proof"])):
            raise ValueError("invalid trust receipt state")
        commitment = event_commitment(event)
        if (body["sequence"] not in (1, 2)
                or operation["id"] != ("synthetic-1", "synthetic-2")[body["sequence"] - 1]
                or operation["version"] != body["sequence"] - 1
                or operation["data"] != "synthetic-outbox-event-v1:" + commitment):
            raise ValueError("trust proof does not bind this signed event")
        return commitment
    except Exception as exc:
        raise chain.WitnessError("unverified synthetic bridge evidence") from exc


class SyntheticTrustBridge:
    """Single-process coordinator. Caller supplies a timeout-bounded guardian.

    Only the original complete signed event may recover a pending trust commit.
    Never access either witness concurrently outside this coordinator.
    """

    def __init__(self, trust_witness, outbox_witness, *, hook=None):
        self.trust = trust_witness
        self.outbox = outbox_witness
        self.hook = hook

    def _checked_histories(self):
        trust_state = self.trust._check()
        receipts = {}
        for entry_id, encoded in self.trust.db.execute(
                "SELECT id,receipt FROM receipts").fetchall():
            receipts[entry_id] = json.loads(encoded)
        with closing(chain.open_db(self.outbox.path)) as db:
            db.execute("BEGIN")
            outbox_state = chain._verify_journal_in_transaction(
                db, self.outbox.actor_public, self.outbox.witness_private.public_key())
            events = [json.loads(row[0]) for row in
                      db.execute("SELECT event FROM receipts ORDER BY sequence")]
        if (trust_state[0] > 2 or outbox_state[0] > trust_state[0]
                or trust_state[0] - outbox_state[0] > 1):
            raise chain.WitnessError("divergent synthetic histories")
        for event in events:
            body = event["body"]
            entry_id = ("synthetic-1", "synthetic-2")[body["sequence"] - 1]
            if entry_id not in receipts:
                raise chain.WitnessError("missing trust proof")
            verify_bound_evidence(event, self.outbox.actor_public, receipts[entry_id])
        return trust_state, outbox_state, receipts, events

    def verify_current(self, event):
        """Re-verify one exact signed event against both histories and guardian.

        This is deliberately distinct from an outbox-local ``confirmed`` cache.
        ``trust_ahead`` means the trust witness has committed this exact event
        but the outbox witness has not yet done so; recovery must still use
        the same event and ID.  Any guardian divergence or unavailable
        guardian raises ``WitnessError`` and must not be reported as verified.
        """
        try:
            body = chain.verify(self.outbox.actor_public, event)
            chain.check_event(body)
            sequence = body["sequence"]
            if sequence not in (1, 2):
                raise ValueError("fixture supports two events")
            trust_state, outbox_state, receipts, events = self._checked_histories()
            entry_id = ("synthetic-1", "synthetic-2")[sequence - 1]
            receipt = receipts.get(entry_id)
            if receipt is None:
                raise ValueError("missing trust receipt")
            verify_bound_evidence(event, self.outbox.actor_public, receipt)
            if outbox_state[0] == sequence:
                if event not in events:
                    raise ValueError("event absent from outbox witness")
                state = "verified"
            elif trust_state[0] == sequence and outbox_state == (sequence - 1, body["previous"]):
                state = "trust_ahead"
            else:
                raise ValueError("stale or divergent event position")
            return {"state": state, "sequence": sequence,
                    "trust_version": trust_state[0], "trust_head": trust_state[1],
                    "outbox_version": outbox_state[0], "outbox_head": outbox_state[1],
                    "receipt": receipt}
        except chain.WitnessError:
            raise
        except Exception as exc:
            raise chain.WitnessError("current synthetic trust state unverified") from exc

    def exchange(self, event):
        try:
            body = chain.verify(self.outbox.actor_public, event)
            chain.check_event(body)
            sequence = body["sequence"]
            if sequence not in (1, 2):
                raise ValueError("fixture supports two events")
            trust_state, outbox_state, receipts, _events = self._checked_histories()
            entry_id = ("synthetic-1", "synthetic-2")[sequence - 1]
            receipt = receipts.get(entry_id)
            if receipt is not None:
                verify_bound_evidence(event, self.outbox.actor_public, receipt)
                operation = receipt["body"]["proof"]["payload"]["operation"]
            else:
                if (trust_state[0] != sequence - 1
                        or outbox_state != (sequence - 1, body["previous"])):
                    raise ValueError("stale or divergent head")
                operation = {"actor": trust.ACTOR, "db": trust.DATABASE,
                             "action": trust.ACTION, "id": entry_id,
                             "version": trust_state[0], "head": trust_state[1],
                             "audience": trust.AUDIENCE,
                             "data": "synthetic-outbox-event-v1:" + event_commitment(event)}
            # A fresh challenge permits Witness.submit to return the originally
            # persisted receipt on retry, even after the witness restarted.
            trust_receipt = self.trust.submit(
                trust.actor_proof(self.trust.challenge(), operation))
            verify_bound_evidence(event, self.outbox.actor_public, trust_receipt)
            if receipt is not None and receipt != trust_receipt:
                raise ValueError("substituted trust receipt")
            if self.hook is not None:
                self.hook("after_trust_commit")
            result = self.outbox.exchange(event)
            self._checked_histories()
            if self.hook is not None:
                self.hook("after_outbox_commit")
            return result
        except chain.WitnessError:
            raise
        except Exception as exc:
            raise chain.WitnessError("synthetic bridge unavailable or divergent") from exc


def build_trust_synthetic_server(directory, bridge, actor_private,
                                 outbox_witness_public, *, hook=None):
    """Build the isolated synthetic MCP adapter around ``bridge``.

    The caller supplies generated test keys and an already constructed
    single-process bridge.  This adapter never uses the production server or
    database.  Its tools accept only the two fixed synthetic actions and a
    stable 32-byte hex ID chosen by the caller before submission.
    """
    root = Path(directory)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise ValueError("invalid synthetic directory")
    root = root.resolve()
    temp_root = Path(tempfile.gettempdir()).resolve()
    if not root.is_relative_to(temp_root) or root == temp_root or root.stat().st_mode & 0o077:
        raise ValueError("private synthetic temporary directory required")
    client = OutboxClient(str(root / "synthetic-trust-client.db"), actor_private,
                          outbox_witness_public, bridge.exchange)
    server = FastMCP("synthetic-trust-outbox-only")

    def verified_status(record):
        event = record["event"]
        action = event["body"]["action"]
        try:
            current = bridge.verify_current(event)
        except Exception:
            state = ("unverified_local_confirmation"
                     if record["status"] == "confirmed" else "uncertain_unverified")
            return {"state": state, "action": action, "receipt": record["receipt"],
                    "trust_receipt": None}
        return {"state": ("confirmed_trust_verified"
                         if current["state"] == "verified" else "trust_ahead"),
                "action": action, "receipt": record["receipt"],
                "trust_receipt": current["receipt"]}

    def status_for(request_id):
        record = client.lookup(request_id)
        if record is None:
            return {"state": "absent_local", "action": None, "receipt": None,
                    "trust_receipt": None}
        return verified_status(record)

    @server.tool()
    def synth_submit(id: str, action: str) -> dict:
        """Submit/retry a fixed synthetic action by its stable ID."""
        if not chain.valid_hex(id) or action not in (chain.ACTION, chain.ALT_ACTION):
            return {"error": "INVALID_ARGUMENT"}
        try:
            client.append(id, action=action, hook=hook)
        except Uncertain:
            try:
                return status_for(id)
            except Exception:
                return {"state": "uncertain_unverified", "action": action,
                        "receipt": None, "trust_receipt": None}
        except chain.WitnessError:
            try:
                result = status_for(id)
            except Exception:
                return {"error": "UNAVAILABLE"}
            if result["state"] == "absent_local" or result["action"] != action:
                return {"error": "REJECTED"}
            return result
        except Exception:
            try:
                result = status_for(id)
            except Exception:
                return {"error": "UNAVAILABLE"}
            if result["state"] == "absent_local" or result["action"] != action:
                return {"error": "UNAVAILABLE"}
            return result
        try:
            return status_for(id)
        except Exception:
            return {"state": "unverified_local_confirmation", "action": action,
                    "receipt": None, "trust_receipt": None}

    @server.tool()
    def synth_status(id: str) -> dict:
        """Report local state only after a current trust verification."""
        if not chain.valid_hex(id):
            return {"error": "INVALID_ARGUMENT"}
        try:
            return status_for(id)
        except Exception:
            return {"error": "UNAVAILABLE"}

    return server


class _EphemeralGuardian:
    """In-memory compare-and-advance reference for the synthetic launcher."""

    def __init__(self):
        self._state = (0, trust.GENESIS)
        self._lock = threading.Lock()

    def get(self):
        with self._lock:
            return self._state

    def advance(self, old, new):
        with self._lock:
            if self._state != tuple(old):
                return False
            self._state = tuple(new)
            return True


def build_ephemeral_synthetic_server():
    """Create a disposable synthetic MCP server and its temporary root.

    Keys are generated for this process only and all fixture databases live
    under a fresh private temporary directory.  The caller owns cleanup of
    the returned root.  This is a test launcher, not a production trust root:
    the guardian is in-memory and disappears with the process.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    preferred = Path("/tmp/opencode")
    root = Path(tempfile.mkdtemp(
        prefix="memoire-synthetic-trust-",
        dir=str(preferred) if preferred.is_dir() else None))
    root.chmod(0o700)
    trust_dir = root / "trust"
    trust_dir.mkdir(mode=0o700)
    actor = Ed25519PrivateKey.generate()
    witness_key = Ed25519PrivateKey.generate()
    trust_witness = trust.Witness.create(trust_dir, _EphemeralGuardian())
    outbox_witness = OutboxWitness(str(root / "outbox-witness.db"),
                                   actor.public_key(), witness_key)
    bridge = SyntheticTrustBridge(trust_witness, outbox_witness)
    server = build_trust_synthetic_server(root, bridge, actor,
                                          witness_key.public_key())
    return server, root
