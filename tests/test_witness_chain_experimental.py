"""Disposable synthetic experiments, not production security claims."""
import json
import multiprocessing
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except ImportError:
    HAS_CRYPTOGRAPHY = False
else:
    HAS_CRYPTOGRAPHY = True
    from memoire.witness_chain_experimental import (
        ACTION, ACTOR, DB_ID, DOMAIN, GENESIS, VERSION, SyntheticClient,
        SyntheticWitness, WitnessError, canonical, next_digest, sign, verify_journal,
    )


def public_bytes(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def witness_process(pipe, path, actor_public):
    key = Ed25519PrivateKey.generate()
    witness = SyntheticWitness(path, Ed25519PublicKey.from_public_bytes(actor_public), key)
    pipe.send((os.getpid(), public_bytes(key.public_key())))
    try:
        while True:
            request = pipe.recv()
            if request is None:
                break
            try:
                pipe.send((True, witness.exchange(request)))
            except WitnessError:
                pipe.send((False, None))
    except EOFError:
        pass
    finally:
        pipe.close()


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography dependency unavailable")
class ChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.actor = Ed25519PrivateKey.generate()
        self.key = Ed25519PrivateKey.generate()
        self.wpath = self.root / "witness.db"
        self.cpath = self.root / "client.db"
        self.witness = SyntheticWitness(self.wpath, self.actor.public_key(), self.key)
        self.client = SyntheticClient(self.cpath, self.actor, self.key.public_key(), self.witness.exchange)

    def event(self, **changes):
        body = {"domain": DOMAIN, "version": VERSION, "db": DB_ID, "actor": ACTOR,
                "sequence": 1, "previous": GENESIS, "action": ACTION, "nonce": "a" * 64}
        body.update(changes)
        return sign(self.actor, body)

    def journal(self):
        return verify_journal(self.wpath, self.actor.public_key(), self.key.public_key())

    def test_signed_events_and_journal(self):
        first = self.client.append(1, GENESIS)
        second = self.client.append(2, first[1])
        self.assertEqual(self.journal(), second)
        self.assertEqual(verify_journal(self.cpath, self.actor.public_key(), self.key.public_key()), second)
        for path in (self.wpath, self.cpath):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with closing(sqlite3.connect(self.wpath)) as db:
            entries = db.execute("SELECT event FROM receipts ORDER BY sequence").fetchall()
        events = [json.loads(row[0]) for row in entries]
        self.assertEqual(events[0]["body"]["previous"], GENESIS)
        self.assertEqual(next_digest(events[0]), first[1])
        self.assertEqual(events[1]["body"]["previous"], first[1])

    def test_reject_context_fields_and_malicious_signatures(self):
        for field, value in (("domain", "bad"), ("version", 2), ("version", True),
                             ("db", "other"), ("actor", "other"), ("action", "other"),
                             ("sequence", True), ("nonce", "bad"), ("extra", "x")):
            with self.subTest(field=field, value=value), self.assertRaises(WitnessError):
                self.witness.exchange(self.event(**{field: value}))
        forged = self.event()
        forged["signature"] = Ed25519PrivateKey.generate().sign(canonical(forged["body"])).hex()
        with self.assertRaises(WitnessError):
            self.witness.exchange(forged)
        altered = self.event()
        altered["body"]["nonce"] = "b" * 64
        with self.assertRaises(WitnessError):
            self.witness.exchange(altered)
        self.assertEqual(self.journal(), (0, GENESIS))

    def test_replay_nonce_and_fork(self):
        event = self.event()
        receipt = self.witness.exchange(event)
        digest = receipt["body"]["digest"]
        for bad in (event, self.event(sequence=2, previous=digest),
                    self.event(sequence=2, previous="f" * 64, nonce="b" * 64)):
            with self.assertRaises(WitnessError):
                self.witness.exchange(bad)
        with self.assertRaises(WitnessError):
            self.client.append(1, GENESIS)
        self.assertEqual(self.journal(), (1, digest))

    def test_local_rollback_and_unavailable(self):
        result = self.client.append(1, GENESIS)
        with closing(sqlite3.connect(self.cpath)) as db, db:
            db.execute("UPDATE state SET sequence=0,digest=?", (GENESIS,))
        with self.assertRaises(WitnessError):
            self.client.append(1, GENESIS)
        self.assertEqual(self.journal(), result)
        def absent(_):
            raise OSError("offline")
        client = SyntheticClient(self.root / "offline.db", self.actor, self.key.public_key(), absent)
        with self.assertRaises(WitnessError):
            client.append(1, GENESIS)
        with closing(sqlite3.connect(self.root / "offline.db")) as db:
            self.assertEqual(db.execute("SELECT sequence,digest FROM state").fetchone(), (0, GENESIS))

    def test_receipt_substitution_and_wrong_key(self):
        old = self.witness.exchange(self.event())
        for exchange, public in ((lambda _: old, self.key.public_key()),
                                 (lambda _: old, Ed25519PrivateKey.generate().public_key())):
            client = SyntheticClient(self.root / "substitute.db", self.actor, public, exchange)
            with self.assertRaises(WitnessError):
                client.append(1, GENESIS)

    def test_journal_tampering_detected(self):
        self.witness.exchange(self.event())
        with closing(sqlite3.connect(self.wpath)) as db:
            original = db.execute("SELECT event FROM receipts").fetchone()[0]
        for field in ("actor", "action", "nonce", "proof"):
            event = json.loads(original)
            if field == "proof":
                event["signature"] = "0" * 128
            else:
                event["body"][field] = "b" * 64
            with closing(sqlite3.connect(self.wpath)) as db, db:
                db.execute("UPDATE receipts SET event=?", (canonical(event).decode("ascii"),))
            with self.subTest(field=field), self.assertRaises(WitnessError):
                self.journal()
        with closing(sqlite3.connect(self.wpath)) as db, db:
            db.execute("UPDATE receipts SET event=?", (original,))
        self.journal()

    def test_corrupted_prefix_blocks_next_append(self):
        first = self.witness.exchange(self.event())
        with closing(sqlite3.connect(self.wpath)) as db, db:
            db.execute("UPDATE receipts SET signature=?", ("0" * 128,))
        with self.assertRaises(WitnessError):
            self.witness.exchange(self.event(sequence=2, previous=first["body"]["digest"], nonce="b" * 64))
        with closing(sqlite3.connect(self.wpath)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 1)

    def test_receipt_deletion_reordering_and_wrong_key_detected(self):
        for operation in ("DELETE FROM receipts",
                          "UPDATE receipts SET sequence=8",
                          "UPDATE receipts SET signature='" + "0" * 128 + "'"):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "witness.db"
                witness = SyntheticWitness(path, self.actor.public_key(), self.key)
                witness.exchange(self.event())
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute(operation)
                with self.assertRaises(WitnessError):
                    verify_journal(path, self.actor.public_key(), self.key.public_key())
        self.witness.exchange(self.event())
        with self.assertRaises(WitnessError):
            verify_journal(self.wpath, self.actor.public_key(), Ed25519PrivateKey.generate().public_key())

    def test_read_missing_journal_never_creates_database(self):
        missing = self.root / "missing.db"
        with self.assertRaises(WitnessError):
            verify_journal(missing, self.actor.public_key(), self.key.public_key())
        self.assertFalse(missing.exists())

    def test_missing_parent_initialization_fails_closed(self):
        absent = self.root / "no-parent" / "state.db"
        with self.assertRaises(WitnessError):
            SyntheticWitness(absent, self.actor.public_key(), self.key)
        with self.assertRaises(WitnessError):
            SyntheticClient(absent, self.actor, self.key.public_key(), self.witness.exchange)
        self.assertFalse(absent.exists())

    def test_lost_reply_after_witness_commit_has_no_automatic_recovery(self):
        def lose_after_commit(event):
            self.witness.exchange(event)
            raise OSError("synthetic response lost")
        client = SyntheticClient(self.root / "lost.db", self.actor, self.key.public_key(), lose_after_commit)
        with self.assertRaises(WitnessError):
            client.append(1, GENESIS)
        self.assertEqual(self.journal()[0], 1)
        with closing(sqlite3.connect(self.root / "lost.db")) as db:
            self.assertEqual(db.execute("SELECT sequence,digest FROM state").fetchone(), (0, GENESIS))
        with self.assertRaises(WitnessError):
            SyntheticClient(self.root / "lost.db", self.actor, self.key.public_key(),
                            self.witness.exchange).append(1, GENESIS)

    def test_witness_state_and_journal_rollback_is_not_detected(self):
        event = self.event()
        original = self.witness.exchange(event)
        # A privileged actor restoring both state and journal defeats the experiment.
        with closing(sqlite3.connect(self.wpath)) as db, db:
            db.execute("DELETE FROM receipts")
            db.execute("UPDATE state SET sequence=0,digest=?", (GENESIS,))
        self.assertEqual(self.journal(), (0, GENESIS))
        self.assertEqual(self.witness.exchange(event), original)

    def test_concurrent_forks_one_winner(self):
        barrier = threading.Barrier(2)
        results = []
        def run(nonce):
            barrier.wait()
            try:
                self.witness.exchange(self.event(nonce=nonce))
                results.append(True)
            except WitnessError:
                results.append(False)
        threads = [threading.Thread(target=run, args=(c * 64,)) for c in "ab"]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
            self.assertFalse(thread.is_alive())
        self.assertEqual(sorted(results), [False, True])
        self.journal()

    def test_spawn_process_ipc(self):
        ctx = multiprocessing.get_context("spawn")
        parent, child = ctx.Pipe()
        path = self.root / "ipc-witness.db"
        process = ctx.Process(target=witness_process, args=(child, path, public_bytes(self.actor.public_key())))
        process.start()
        child.close()
        try:
            self.assertTrue(parent.poll(10))
            pid, public = parent.recv()
            self.assertNotEqual(pid, os.getpid())
            def exchange(event):
                parent.send(event)
                if not parent.poll(5):
                    raise OSError("timeout")
                ok, response = parent.recv()
                if not ok:
                    raise WitnessError("rejected")
                return response
            public = Ed25519PublicKey.from_public_bytes(public)
            client = SyntheticClient(self.root / "ipc-client.db", self.actor, public, exchange)
            result = client.append(1, GENESIS)
            self.assertEqual(verify_journal(path, self.actor.public_key(), public), result)
            parent.send(None)
            process.join(10)
            self.assertFalse(process.is_alive())
            self.assertEqual(process.exitcode, 0)
            with self.assertRaises(WitnessError):
                client.append(2, result[1])
        finally:
            parent.close()
            if process.is_alive():
                process.terminate()
                process.join(5)


if __name__ == "__main__":
    unittest.main()
