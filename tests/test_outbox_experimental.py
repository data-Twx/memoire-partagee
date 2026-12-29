"""Isolated synthetic tests; no real keys, identities or databases."""
import multiprocessing
import os
import secrets
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives import serialization
    from memoire import witness_chain_experimental as chain
    from memoire.outbox_experimental import OutboxClient, OutboxWitness, Uncertain
except ImportError:
    Ed25519PrivateKey = None


def witness_process(pipe, path, actor_public_bytes, witness_private_bytes, stop_at=None):
    actor = Ed25519PublicKey.from_public_bytes(actor_public_bytes)
    key = Ed25519PrivateKey.from_private_bytes(witness_private_bytes)
    def stop(stage):
        if stage == stop_at:
            os._exit(24)
    witness = OutboxWitness(path, actor, key, stop)
    pipe.send("ready")
    while True:
        event = pipe.recv()
        if event is None:
            break
        try:
            pipe.send(("ok", witness.exchange(event)))
        except Exception as exc:
            pipe.send(("error", str(exc)))
    pipe.close()


def crashed_client_process(path, actor_private_bytes, witness_public_bytes, pipe, request_id, stop_at):
    actor = Ed25519PrivateKey.from_private_bytes(actor_private_bytes)
    witness = Ed25519PublicKey.from_public_bytes(witness_public_bytes)
    def exchange(event):
        pipe.send(event)
        if not pipe.poll(5):
            raise TimeoutError("synthetic witness reply timed out")
        status, response = pipe.recv()
        if status != "ok":
            raise chain.WitnessError("synthetic witness rejected")
        return response
    def stop(stage):
        if stage == stop_at:
            os._exit(23)
    OutboxClient(path, actor, witness, exchange).append(request_id, hook=stop)
    os._exit(0)


@unittest.skipIf(Ed25519PrivateKey is None, "cryptography unavailable")
class OutboxTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.client_path = str(Path(self.temp.name) / "client.db")
        self.witness_path = str(Path(self.temp.name) / "witness.db")
        self.actor = Ed25519PrivateKey.generate()
        self.witness_key = Ed25519PrivateKey.generate()
        self.ctx = multiprocessing.get_context("spawn")
        self.start_witness()

    def start_witness(self, stop_at=None):
        public = self.actor.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        private = self.witness_key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        self.pipe, child = self.ctx.Pipe()
        self.process = self.ctx.Process(target=witness_process, args=(
            child, self.witness_path, public, private, stop_at))
        self.process.start()
        child.close()
        self.addCleanup(self.stop_witness)
        self.assertTrue(self.pipe.poll(10), "synthetic witness startup timed out")
        self.assertEqual(self.pipe.recv(), "ready")

    def stop_witness(self):
        if self.process.is_alive():
            try:
                self.pipe.send(None)
            except (OSError, EOFError):
                pass
            self.process.join(5)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(5)
        if self.process.is_alive():
            self.process.kill()
            self.process.join(5)
        self.pipe.close()

    def exchange(self, event):
        self.pipe.send(event)
        if not self.pipe.poll(5):
            raise TimeoutError("synthetic witness reply timed out")
        status, result = self.pipe.recv()
        if status != "ok":
            raise chain.WitnessError(result)
        return result

    def client(self, exchange=None):
        return OutboxClient(self.client_path, self.actor, self.witness_key.public_key(),
                            exchange or self.exchange)

    def counts(self):
        with closing(sqlite3.connect(self.client_path)) as db:
            effects = db.execute("SELECT COUNT(*) FROM effects").fetchone()[0]
            local = db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0]
        with closing(sqlite3.connect(self.witness_path)) as db:
            remote = db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0]
        return effects, local, remote

    def fail_at(self, target):
        def hook(stage):
            if stage == target:
                raise RuntimeError(stage)
        return hook

    def test_injected_crashes_and_recovery(self):
        for stage in ("before_local_commit", "after_local_commit", "before_send",
                      "after_receive", "before_confirmation_commit", "after_confirmation"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory:
                self.client_path = str(Path(directory) / "client.db")
                # Each scenario starts a fresh witness chain.
                self.stop_witness()
                self.witness_path = str(Path(directory) / "witness.db")
                self.start_witness()
                c = self.client()
                request_id = secrets.token_hex(32)
                with self.assertRaises(RuntimeError):
                    c.append(request_id, hook=self.fail_at(stage))
                c = self.client()
                pending = c.pending()
                if stage == "before_local_commit":
                    self.assertEqual(pending, [])
                    self.assertEqual(self.counts(), (0, 0, 0))
                    c.append(request_id)
                    self.assertEqual(self.counts(), (1, 1, 1))
                    continue
                with closing(sqlite3.connect(self.client_path)) as db:
                    self.assertEqual(request_id, db.execute("SELECT id FROM outbox").fetchone()[0])
                record = c.lookup(request_id)
                self.assertEqual(record["id"], request_id)
                if stage != "after_confirmation":
                    self.assertEqual(record["status"], "pending")
                    self.assertEqual(record["outcome"], "uncertain")
                    self.assertEqual(pending, [record["event"]])
                    with self.assertRaises(chain.WitnessError):
                        c.append(secrets.token_hex(32))
                    receipt = c.append(request_id)
                else:
                    self.assertEqual(record["status"], "confirmed")
                    receipt = record["receipt"]
                    self.assertIsNone(c.resume())
                c = self.client()
                self.assertEqual(c.lookup(request_id)["receipt"], receipt)
                self.assertEqual(c.lookup(request_id)["status"], "confirmed")
                self.assertEqual(c.append(request_id), receipt)
                self.assertEqual(self.exchange(record["event"]), receipt)
                self.assertEqual(self.counts(), (1, 1, 1))

    def test_abrupt_client_exit_at_transaction_boundaries(self):
        actor_private = self.actor.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        witness_public = self.witness_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        stages = ("before_local_commit", "after_local_commit", "before_send",
                  "after_receive", "before_confirmation_commit", "after_confirmation")
        for stage in stages:
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory:
                self.stop_witness()
                self.client_path = str(Path(directory) / "client.db")
                self.witness_path = str(Path(directory) / "witness.db")
                self.start_witness()
                request_id = secrets.token_hex(32)
                process = self.ctx.Process(target=crashed_client_process, args=(
                    self.client_path, actor_private, witness_public, self.pipe, request_id, stage))
                process.start()
                try:
                    process.join(10)
                    self.assertFalse(process.is_alive(), "synthetic client did not exit")
                    self.assertEqual(process.exitcode, 23)
                finally:
                    if process.is_alive():
                        process.terminate()
                        process.join(5)
                client = self.client()
                record = client.lookup(request_id)
                if stage == "before_local_commit":
                    self.assertIsNone(record)
                    self.assertEqual(self.counts(), (0, 0, 0))
                else:
                    self.assertEqual(record["status"],
                                     "confirmed" if stage == "after_confirmation" else "pending")
                receipt = client.append(request_id)
                self.assertEqual(client.append(request_id), receipt)
                self.assertEqual(self.counts(), (1, 1, 1))

    def test_lost_response_restart_and_no_sqlite_transaction_during_ipc(self):
        sent = []
        def lost(event):
            sent.append(event)
            # A second writer can obtain a lock while IPC is in progress.
            with closing(sqlite3.connect(self.client_path, timeout=0)) as db:
                db.execute("BEGIN IMMEDIATE")
                db.rollback()
            with self.assertRaises(chain.WitnessError):
                c.append(secrets.token_hex(32))
            self.exchange(event)
            raise OSError("simulated lost response")
        c = self.client(lost)
        request_id = secrets.token_hex(32)
        with self.assertRaises(Uncertain):
            c.append(request_id)
        event = c.pending()[0]
        self.assertEqual(request_id, event["body"]["nonce"])
        self.stop_witness()
        self.start_witness()
        c = self.client()
        self.assertEqual(c.pending(), [event])
        receipt = c.append(request_id)
        self.assertEqual(sent, [event])
        self.assertEqual(c.lookup(request_id, event)["receipt"], receipt)
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_multiple_lost_responses_recover_same_persisted_receipt(self):
        request_id = secrets.token_hex(32)
        remote_receipts = []
        sent_events = []

        def lose_after_commit(event):
            sent_events.append(event)
            remote_receipts.append(self.exchange(event))
            raise OSError("synthetic response lost")

        for _ in range(3):
            client = self.client(lose_after_commit)
            with self.assertRaises(Uncertain):
                client.append(request_id)
            record = client.lookup(request_id)
            self.assertEqual(record["status"], "pending")
            self.assertEqual(record["outcome"], "uncertain")
            self.assertEqual(self.counts(), (1, 0, 1))
            self.stop_witness()
            self.start_witness()

        self.assertTrue(all(event == sent_events[0] for event in sent_events))
        self.assertTrue(all(receipt == remote_receipts[0] for receipt in remote_receipts))
        client = self.client()
        receipt = client.append(request_id)
        self.assertEqual(receipt, remote_receipts[0])
        self.assertEqual(client.lookup(request_id)["status"], "confirmed")
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_duplicate_and_conflicting_id_concurrently(self):
        c = self.client(lambda event: (_ for _ in ()).throw(OSError("offline")))
        request_id = secrets.token_hex(32)
        with self.assertRaises(Uncertain):
            c.append(request_id)
        event = c.pending()[0]
        modified_body = dict(event["body"], action="synthetic-append", sequence=2)
        conflicting = chain.sign(self.actor, modified_body)
        request_id = event["body"]["nonce"]
        with self.assertRaises(chain.WitnessError):
            c.lookup(request_id, conflicting)
        with self.assertRaises(chain.WitnessError):
            c.append(request_id, expected_event=conflicting)
        # Independent connections concurrently serialize on the witness DB.
        witness = OutboxWitness(self.witness_path, self.actor.public_key(), self.witness_key)
        barrier = threading.Barrier(2)
        def send(value):
            barrier.wait()
            try:
                return witness.exchange(value)
            except chain.WitnessError:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(send, [event, event]))
        self.assertEqual(results[0], results[1])
        self.assertIsNotNone(results[0])
        with self.assertRaises(chain.WitnessError):
            witness.exchange(conflicting)
        barrier = threading.Barrier(2)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results_mixed = list(pool.map(send, [event, conflicting]))
        self.assertEqual(results_mixed, [results[0], None])
        self.assertEqual(self.exchange(event), results[0])
        c.exchange = self.exchange
        self.assertEqual(c.append(request_id), results[0])
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_conflicting_same_id_race_on_fresh_witness(self):
        client = self.client(lambda _: (_ for _ in ()).throw(OSError("offline")))
        request_id = secrets.token_hex(32)
        with self.assertRaises(Uncertain):
            client.append(request_id)
        event = client.pending()[0]
        conflict = chain.sign(self.actor, dict(event["body"], action=chain.ALT_ACTION))
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "witness.db")
            witness = OutboxWitness(path, self.actor.public_key(), self.witness_key)
            barrier = threading.Barrier(2)
            def send(message):
                barrier.wait(timeout=5)
                try:
                    return witness.exchange(message)
                except chain.WitnessError:
                    return None
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(send, [event, conflict]))
            self.assertEqual(sum(result is not None for result in results), 1)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 1)
            with self.assertRaises(chain.WitnessError):
                witness.exchange(conflict if results[0] is not None else event)

    def test_same_id_with_different_action_rejected_locally(self):
        request_id = secrets.token_hex(32)
        client = self.client()
        receipt = client.append(request_id, action=chain.ACTION)
        with self.assertRaises(chain.WitnessError):
            client.append(request_id, action=chain.ALT_ACTION)
        with self.assertRaises(TypeError):
            client.append(request_id, chain.ALT_ACTION)
        self.assertEqual(client.append(request_id, action=chain.ACTION), receipt)
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_synthetic_effect_action_must_match_signed_event(self):
        request_id = secrets.token_hex(32)
        client = self.client()
        client.append(request_id, action=chain.ACTION)
        with closing(sqlite3.connect(self.client_path)) as db, db:
            db.execute("UPDATE effects SET action=? WHERE id=?", (chain.ALT_ACTION, request_id))
        with self.assertRaises(chain.WitnessError):
            client.lookup(request_id)

    def test_absence_invalid_proofs_and_corruption(self):
        c = self.client(lambda event: (_ for _ in ()).throw(EOFError("absent")))
        request_id = secrets.token_hex(32)
        with self.assertRaises(Uncertain):
            c.append(request_id)
        event = c.pending()[0]
        bad = dict(event, signature="00" * 64)
        with self.assertRaises(chain.WitnessError):
            self.exchange(bad)
        c.exchange = lambda _: chain.sign(Ed25519PrivateKey.generate(), {})
        with self.assertRaises(Uncertain):
            c.resume()
        self.assertEqual(c.pending(), [event])
        with closing(sqlite3.connect(self.client_path)) as db, db:
            db.execute("UPDATE outbox SET event='{}'")
        with self.assertRaises(chain.WitnessError):
            c.pending()

    def test_committed_witness_generic_exception_and_forged_receipt(self):
        for mode in ("exception", "forged"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                self.stop_witness()
                self.client_path = str(Path(directory) / "client.db")
                self.witness_path = str(Path(directory) / "witness.db")
                self.start_witness()
                def faulty(event):
                    self.exchange(event)
                    if mode == "exception":
                        raise RuntimeError("transport failure")
                    return chain.sign(Ed25519PrivateKey.generate(), {})
                c = self.client(faulty)
                request_id = secrets.token_hex(32)
                with self.assertRaises(Uncertain):
                    c.append(request_id)
                self.assertEqual(c.lookup(request_id)["status"], "pending")
                self.assertEqual(self.counts(), (1, 0, 1))
                c = self.client()
                receipt = c.append(request_id)
                self.assertEqual(c.append(request_id), receipt)
                self.assertEqual(self.counts(), (1, 1, 1))

    def test_late_confirmation_with_new_pending(self):
        witness = OutboxWitness(self.witness_path, self.actor.public_key(), self.witness_key)
        reached, release = threading.Event(), threading.Event()
        def delayed(event):
            receipt = witness.exchange(event)
            reached.set()
            if not release.wait(5):
                raise TimeoutError("test synchronization failed")
            return receipt
        c = self.client(delayed)
        request_id = secrets.token_hex(32)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(c.append, request_id)
            try:
                self.assertTrue(reached.wait(5))
                event = c.pending()[0]
                winner = self.client(witness.exchange)
                receipt = winner.append(request_id)
                next_id = secrets.token_hex(32)
                with self.assertRaises(RuntimeError):
                    winner.append(next_id, hook=self.fail_at("before_send"))
                self.assertEqual(winner.lookup(next_id)["status"], "pending")
                release.set()
                self.assertEqual(future.result(timeout=5), receipt)
                self.assertEqual(winner.lookup(request_id, event)["receipt"], receipt)
                self.assertEqual(winner.lookup(next_id)["status"], "pending")
                self.assertEqual(self.counts(), (2, 1, 1))
            finally:
                release.set()

    def test_return_is_bound_to_original_id_after_interleaved_confirmation(self):
        witness = OutboxWitness(self.witness_path, self.actor.public_key(), self.witness_key)
        first_id, next_id = secrets.token_hex(32), secrets.token_hex(32)
        original = self.client(witness.exchange)
        other = self.client(witness.exchange)
        saved = {}

        def interleave(stage):
            if stage == "after_local_commit":
                saved["receipt"] = other.append(first_id)
                with self.assertRaises(RuntimeError):
                    other.append(next_id, hook=self.fail_at("before_send"))

        received = original.append(first_id, hook=interleave)
        self.assertEqual(received, saved["receipt"])
        self.assertEqual(received["body"]["nonce"], first_id)
        self.assertEqual(other.lookup(next_id)["status"], "pending")
        self.assertEqual(self.counts(), (2, 1, 1))

    def test_return_receipt_if_other_client_confirmed_before_selection(self):
        witness = OutboxWitness(self.witness_path, self.actor.public_key(), self.witness_key)
        request_id = secrets.token_hex(32)
        original, other = self.client(witness.exchange), self.client(witness.exchange)
        saved = {}
        def interleave(stage):
            if stage == "after_local_commit":
                saved["receipt"] = other.append(request_id)
        self.assertEqual(original.append(request_id, hook=interleave), saved["receipt"])
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_witness_commit_boundaries(self):
        for stage, remote_count in (("before_witness_commit", 0), ("after_witness_commit", 1)):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory:
                self.stop_witness()
                self.client_path = str(Path(directory) / "client.db")
                self.witness_path = str(Path(directory) / "witness.db")
                witness = OutboxWitness(self.witness_path, self.actor.public_key(),
                                        self.witness_key, self.fail_at(stage))
                c = self.client(witness.exchange)
                request_id = secrets.token_hex(32)
                with self.assertRaises(Uncertain):
                    c.append(request_id)
                event = c.pending()[0]
                self.assertEqual(self.counts(), (1, 0, remote_count))
                witness = OutboxWitness(self.witness_path, self.actor.public_key(), self.witness_key)
                c = self.client(witness.exchange)
                receipt = c.append(request_id)
                self.assertEqual(witness.exchange(event), receipt)
                self.assertEqual(self.counts(), (1, 1, 1))

    def test_abrupt_witness_exit_before_and_after_commit(self):
        for stage, remote_count in (("before_witness_commit", 0), ("after_witness_commit", 1)):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory:
                self.stop_witness()
                self.client_path = str(Path(directory) / "client.db")
                self.witness_path = str(Path(directory) / "witness.db")
                self.start_witness(stop_at=stage)
                request_id = secrets.token_hex(32)
                client = self.client()
                with self.assertRaises(Uncertain):
                    client.append(request_id)
                self.process.join(10)
                self.assertEqual(self.process.exitcode, 24)
                self.assertEqual(self.counts(), (1, 0, remote_count))
                self.stop_witness()
                self.start_witness()
                recovered = self.client()
                receipt = recovered.append(request_id)
                self.assertEqual(recovered.append(request_id), receipt)
                self.assertEqual(self.counts(), (1, 1, 1))


if __name__ == "__main__":
    unittest.main()
