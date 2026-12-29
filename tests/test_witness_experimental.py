"""Synthetic, disposable protocol experiments; never use a real database."""
import multiprocessing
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
    from memoire.witness_experimental import GENESIS, SyntheticWitness, WitnessClient, WitnessError, _sign


def public_bytes(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def witness_process(connection, path, client_public):
    key = Ed25519PrivateKey.generate()
    witness = SyntheticWitness(path, "w1", key, {"c1": Ed25519PublicKey.from_public_bytes(client_public)})
    connection.send(public_bytes(key.public_key()))
    try:
        while True:
            request = connection.recv()
            if request is None:
                break
            try:
                connection.send((True, witness.exchange(request)))
            except WitnessError:
                connection.send((False, None))
    except EOFError:
        pass
    finally:
        connection.close()


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography dependency unavailable")
class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.client_key = Ed25519PrivateKey.generate()
        self.witness_key = Ed25519PrivateKey.generate()
        self.server = SyntheticWitness(self.root / "server.db", "w1", self.witness_key,
                                       {"c1": self.client_key.public_key()})
        self.client = self.make_client(self.server.exchange)

    def make_client(self, exchange, key=None, witness="w1", client="c1", path=None):
        return WitnessClient(path or self.root / "client.db", client, self.client_key,
                             witness, key or self.witness_key.public_key(), exchange)

    def request(self, nonce="a" * 64, client="c1", key=None):
        return _sign(key or self.client_key, {
            "protocol": "witness-experimental-v1", "client": client, "witness": "w1",
            "nonce": nonce, "version": 0, "previous": GENESIS, "next": "1" * 64,
        })

    def test_append_and_stale(self):
        self.assertEqual(self.client.append(GENESIS, 0, "1" * 64), (1, "1" * 64))
        with self.assertRaises(WitnessError):
            self.client.append(GENESIS, 0, "2" * 64)
        with self.assertRaises(WitnessError):
            self.client.append("2" * 64, 1, "3" * 64)
        for path in (self.root / "client.db", self.root / "server.db"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_replay_unknown_identity_and_key_substitution(self):
        request = self.request()
        self.server.exchange(request)
        with self.assertRaises(WitnessError):
            self.server.exchange(request)
        with self.assertRaises(WitnessError):
            self.server.exchange(self.request(client="unknown"))
        with self.assertRaises(WitnessError):
            self.server.exchange(self.request(key=Ed25519PrivateKey.generate()))

    def test_reused_nonce_at_current_state(self):
        self.server.exchange(self.request())
        request = _sign(self.client_key, {
            "protocol": "witness-experimental-v1", "client": "c1", "witness": "w1",
            "nonce": "a" * 64, "version": 1, "previous": "1" * 64, "next": "2" * 64,
        })
        with self.assertRaises(WitnessError):
            self.server.exchange(request)

    def test_limit_restoring_witness_state_permits_replay(self):
        request = self.request()
        self.server.exchange(request)
        # Simulation de restauration simultanée de l'état et des nonces :
        # le témoin expérimental ne possède aucune protection indépendante.
        with closing(sqlite3.connect(self.root / "server.db")) as db, db:
            db.execute("UPDATE state SET version=0, digest=? WHERE id=1", (GENESIS,))
            db.execute("DELETE FROM nonces")
        replay = self.server.exchange(request)
        self.assertEqual(replay["body"]["version"], 1)

    def test_limit_opaque_digest_does_not_prove_audit_extension(self):
        # Le témoin n'a pas reçu de journal à vérifier.
        response = self.server.exchange(self.request())
        self.assertEqual(response["body"]["digest"], "1" * 64)

    def test_bad_witness_key_or_identity(self):
        client = self.make_client(self.server.exchange, key=Ed25519PrivateKey.generate().public_key())
        with self.assertRaises(WitnessError):
            client.append(GENESIS, 0, "1" * 64)
        # A wrong witness ID is rejected before the witness can commit.
        with self.assertRaises(WitnessError):
            self.make_client(self.server.exchange, witness="other").append(GENESIS, 0, "1" * 64)

    def test_old_signed_response_and_tampering(self):
        old = self.server.exchange(self.request())
        with self.assertRaises(WitnessError):
            self.make_client(lambda _: old).append(GENESIS, 0, "1" * 64)
        old["body"]["digest"] = "2" * 64
        with self.assertRaises(WitnessError):
            self.make_client(lambda _: old).append(GENESIS, 0, "2" * 64)

    def test_witness_unavailable(self):
        def absent(_):
            raise OSError("offline")
        with self.assertRaises(WitnessError):
            self.make_client(absent).append(GENESIS, 0, "1" * 64)
        with closing(sqlite3.connect(self.root / "client.db")) as db:
            self.assertEqual(db.execute("SELECT version,digest FROM state").fetchone(), (0, GENESIS))

    def test_concurrent_append_one_winner(self):
        barrier = threading.Barrier(2)
        results = []
        def run(digest):
            barrier.wait()
            try:
                results.append(self.client.append(GENESIS, 0, digest))
            except WitnessError:
                results.append(None)
        threads = [threading.Thread(target=run, args=(str(i) * 64,)) for i in (1, 2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
            self.assertFalse(thread.is_alive())
        self.assertEqual(sum(result is not None for result in results), 1)

    def test_distinct_process_ipc_and_disappearance(self):
        ctx = multiprocessing.get_context("spawn")
        parent, child = ctx.Pipe()
        path = self.root / "ipc-witness.db"
        process = ctx.Process(target=witness_process, args=(child, path, public_bytes(self.client_key.public_key())))
        process.start()
        child.close()
        try:
            self.assertTrue(parent.poll(10))
            public = Ed25519PublicKey.from_public_bytes(parent.recv())
            def exchange(request):
                parent.send(request)
                if not parent.poll(5):
                    raise OSError("witness timeout")
                ok, response = parent.recv()
                if not ok:
                    raise WitnessError("witness rejected")
                return response
            client = self.make_client(exchange, key=public, path=self.root / "ipc-client.db")
            self.assertEqual(client.append(GENESIS, 0, "1" * 64), (1, "1" * 64))
            parent.send(None)
            process.join(10)
            self.assertFalse(process.is_alive())
            self.assertEqual(process.exitcode, 0)
            with self.assertRaises(WitnessError):
                client.append("1" * 64, 1, "2" * 64)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        finally:
            parent.close()
            if process.is_alive():
                process.terminate()
                process.join(10)


if __name__ == "__main__":
    unittest.main()
