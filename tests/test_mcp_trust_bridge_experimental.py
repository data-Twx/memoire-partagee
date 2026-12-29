"""Synthetic bridge tests; no production server or database is involved."""
import asyncio
import copy
import importlib.util
import json
import multiprocessing
import sqlite3
import tempfile
import unittest
from pathlib import Path

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None
if HAS_CRYPTOGRAPHY:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from memoire import trust_interface_experimental as trust
    from memoire import witness_chain_experimental as chain
    from memoire.mcp_trust_bridge_experimental import (
        SyntheticTrustBridge, build_trust_synthetic_server, event_commitment,
        verify_bound_evidence,
    )
    from memoire.outbox_experimental import OutboxClient, OutboxWitness, Uncertain


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography not installed")
class BridgeEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.from_private_bytes(b"\x05" * 32)
        body = {"domain": chain.DOMAIN, "version": chain.VERSION, "db": chain.DB_ID,
                "actor": chain.ACTOR, "action": chain.ACTION, "sequence": 1,
                "previous": chain.GENESIS, "nonce": "1" * 64}
        self.event = chain.sign(self.key, body)
        challenge_body = {"nonce": "2" * 64, "audience": trust.AUDIENCE}
        challenge = {"body": challenge_body,
                     "signature": trust.sign(trust.WITNESS_KEY, "challenge-v1", challenge_body)}
        operation = {"actor": trust.ACTOR, "db": trust.DATABASE, "action": trust.ACTION,
                     "id": "synthetic-1", "version": 0, "head": trust.GENESIS,
                     "audience": trust.AUDIENCE, "data": trust.DATA}
        proof = trust.actor_proof(challenge, operation)
        receipt_body = {"proof": proof, "version": 1, "head": trust.event(proof)}
        self.receipt = {"body": receipt_body,
                        "signature": trust.sign(trust.WITNESS_KEY, "receipt-v1", receipt_body)}

    def test_existing_valid_trust_receipt_does_not_bind_event(self):
        with self.assertRaises(chain.WitnessError):
            verify_bound_evidence(self.event, self.key.public_key(), self.receipt)

    def test_forged_and_altered_events_rejected(self):
        bad = copy.deepcopy(self.event)
        bad["body"]["action"] = chain.ALT_ACTION
        forged = chain.sign(Ed25519PrivateKey.generate(), self.event["body"])
        for event in (bad, forged, {"digest": event_commitment(self.event)}):
            with self.subTest(event=event), self.assertRaises(chain.WitnessError):
                verify_bound_evidence(event, self.key.public_key(), self.receipt)

    def test_commitment_covers_complete_signed_event(self):
        changed = copy.deepcopy(self.event)
        changed["signature"] = "0" * 128
        self.assertNotEqual(event_commitment(changed), event_commitment(self.event))

    def test_altered_receipt_rejected(self):
        receipt = copy.deepcopy(self.receipt)
        receipt["body"]["head"] = "f" * 64
        with self.assertRaises(chain.WitnessError):
            verify_bound_evidence(self.event, self.key.public_key(), receipt)


def guardian_worker(pipe):
    state = (0, "0" * 64)
    try:
        while True:
            command, arg = pipe.recv()
            if command == "get":
                pipe.send(state)
            elif command == "advance":
                old, new = arg
                ok = state == old
                if ok:
                    state = new
                pipe.send(ok)
            elif command == "stop":
                break
    except EOFError:
        pass
    finally:
        pipe.close()


class GuardianProxy:
    def __init__(self, pipe):
        self.pipe = pipe

    def request(self, command, arg=None):
        self.pipe.send((command, arg))
        if not self.pipe.poll(2):
            raise TimeoutError("guardian unavailable")
        return self.pipe.recv()

    def get(self):
        return self.request("get")

    def advance(self, old, new):
        return self.request("advance", (old, new))


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography not installed")
class BridgeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(
            dir="/tmp/opencode" if Path("/tmp/opencode").is_dir() else None)
        self.addCleanup(self.tmp.cleanup)
        ctx = multiprocessing.get_context("spawn")
        self.pipe, child = ctx.Pipe()
        self.process = ctx.Process(target=guardian_worker, args=(child,))
        self.process.start()
        child.close()
        self.addCleanup(self.stop)
        self.guard = GuardianProxy(self.pipe)
        self.actor = Ed25519PrivateKey.from_private_bytes(b"\x05" * 32)
        self.key = Ed25519PrivateKey.from_private_bytes(b"\x06" * 32)
        self.witness = trust.Witness.create(self.tmp.name, self.guard)
        self.make_bridge()

    def stop(self):
        if self.witness is not None:
            self.witness.close()
            self.witness = None
        if self.process.is_alive():
            try:
                self.pipe.send(("stop", None))
            except (OSError, EOFError):
                pass
            self.process.join(3)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(3)
        self.pipe.close()

    def make_bridge(self, hook=None):
        outbox = OutboxWitness(str(Path(self.tmp.name) / "outbox-witness.db"),
                               self.actor.public_key(), self.key)
        self.bridge = SyntheticTrustBridge(self.witness, outbox, hook=hook)
        self.client = OutboxClient(str(Path(self.tmp.name) / "outbox-client.db"),
                                   self.actor, self.key.public_key(), self.bridge.exchange)

    def restart(self):
        self.witness.close()
        self.witness = trust.Witness(self.tmp.name, self.guard)
        self.make_bridge()

    def test_crash_recovery_both_commit_boundaries_and_two_actions(self):
        for stage in ("after_trust_commit", "after_outbox_commit"):
            with self.subTest(stage=stage):
                # Each run gets a fresh sequence in the two-event fixture.
                index = 1 if stage == "after_trust_commit" else 2
                request_id = str(index) * 64
                action = chain.ACTION if index == 1 else chain.ALT_ACTION
                def hook(actual):
                    if actual == stage:
                        raise RuntimeError("lost reply")
                self.make_bridge(hook)
                with self.assertRaises(Uncertain):
                    self.client.append(request_id, action=action)
                pending = self.client.lookup(request_id)
                self.assertEqual(pending["status"], "pending")
                self.restart()
                receipt = self.client.append(request_id, action=action)
                self.assertEqual(chain.verify(self.key.public_key(), receipt)["nonce"], request_id)
                self.assertEqual(self.client.lookup(request_id)["status"], "confirmed")
                self.assertEqual(self.witness._check()[0], index)
                self.assertEqual(self.witness.db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], index)

    def test_pending_substitution_and_guardian_absent(self):
        def hook(stage):
            if stage == "after_trust_commit":
                raise RuntimeError("crash")
        self.make_bridge(hook)
        with self.assertRaises(Uncertain):
            self.client.append("a" * 64)
        event = self.client.lookup("a" * 64)["event"]
        forged = copy.deepcopy(event)
        forged["body"]["nonce"] = "b" * 64
        forged = chain.sign(self.actor, forged["body"])
        self.restart()
        with self.assertRaises(chain.WitnessError):
            self.bridge.exchange(forged)
        self.assertEqual(self.bridge.outbox.path and chain.verify_journal(
            self.bridge.outbox.path, self.actor.public_key(), self.key.public_key())[0], 0)
        self.process.terminate()
        self.process.join(3)
        with self.assertRaises(chain.WitnessError):
            self.bridge.exchange(event)

    def test_divergence_after_confirmation_and_local_status_is_not_trust(self):
        self.client.append("c" * 64)
        event = self.client.lookup("c" * 64)["event"]
        self.assertTrue(self.guard.advance(self.guard.get(), (2, "f" * 64)))
        # Existing outbox lookup and confirmed retry are only local observations.
        self.assertEqual(self.client.lookup("c" * 64)["status"], "confirmed")
        self.assertEqual(self.client.append("c" * 64),
                         self.client.lookup("c" * 64)["receipt"])
        with self.assertRaises(chain.WitnessError):
            self.bridge.exchange(event)

    def test_client_holds_no_write_transaction_during_exchange(self):
        exchange = self.bridge.exchange
        path = str(Path(self.tmp.name) / "outbox-client.db")
        def checked(event):
            db = sqlite3.connect(path, timeout=0)
            try:
                db.execute("BEGIN IMMEDIATE")
                db.rollback()
            finally:
                db.close()
            return exchange(event)
        self.client.exchange = checked
        self.client.append("d" * 64)

    def test_verify_current_and_trust_ahead_after_crash(self):
        def hook(stage):
            if stage == "after_trust_commit":
                raise RuntimeError("lost reply")
        self.make_bridge(hook)
        request_id = "e" * 64
        with self.assertRaises(Uncertain):
            self.client.append(request_id)
        event = self.client.lookup(request_id)["event"]
        self.restart()
        current = self.bridge.verify_current(event)
        self.assertEqual(current["state"], "trust_ahead")
        self.assertEqual(current["trust_version"], 1)
        self.assertEqual(current["outbox_version"], 0)
        receipt = self.client.append(request_id)
        self.assertEqual(self.bridge.verify_current(event)["state"], "verified")
        self.assertEqual(self.client.lookup(request_id)["receipt"], receipt)
        with self.assertRaises(chain.WitnessError):
            self.bridge.verify_current(dict(event, signature="0" * 128))

    def test_mcp_adapter_reverifies_before_confirmed(self):
        async def call(server, name, args):
            result = await server.call_tool(name, args)
            if isinstance(result, dict):
                return result
            return json.loads(result[0].text)

        def run(server, name, **args):
            return asyncio.run(call(server, name, args))

        server = build_trust_synthetic_server(
            self.tmp.name, self.bridge, self.actor, self.key.public_key())
        request_id = "9" * 64
        submitted = run(server, "synth_submit", id=request_id, action=chain.ACTION)
        self.assertEqual(submitted["state"], "confirmed_trust_verified")
        self.assertEqual(run(server, "synth_status", id=request_id), submitted)
        # Diverge the guardian after the local receipt is already confirmed.
        self.assertTrue(self.guard.advance(self.guard.get(), (2, "f" * 64)))
        diverged = run(server, "synth_status", id=request_id)
        self.assertEqual(diverged["state"], "unverified_local_confirmation")
        self.assertNotEqual(diverged["state"], "confirmed_trust_verified")
        retry = run(server, "synth_submit", id=request_id, action=chain.ACTION)
        self.assertEqual(retry["state"], "unverified_local_confirmation")

    def test_only_two_fixture_events(self):
        self.client.append("1" * 64)
        self.client.append("2" * 64, action=chain.ALT_ACTION)
        with self.assertRaises(Uncertain):
            self.client.append("3" * 64)
        self.assertEqual(self.witness._check()[0], 2)


if __name__ == "__main__":
    unittest.main()
