"""Synthetic-only integration tests; guardian IPC is bounded, not durable."""
import copy
from contextlib import closing
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest
from unittest import mock

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None
if HAS_CRYPTOGRAPHY:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from memoire.trust_interface_experimental import (
        ACTION, ACTOR, ACTOR_KEY, ACTOR_PUBLIC, AUDIENCE, DATA, DATABASE, FILENAME, GENESIS,
        WITNESS_KEY, WITNESS_PUBLIC, Witness, actor_proof, event, sign, verify,
    )
    GUARD_CLIENT_KEY = Ed25519PrivateKey.from_private_bytes(b"\x03" * 32)
    GUARD_KEY = Ed25519PrivateKey.from_private_bytes(b"\x04" * 32)


def guardian_process(conn, release_late):
    state = (0, "0" * 64)
    seen = set()
    try:
        while True:
            request = json.loads(conn.recv_bytes(4096))
            body = request["body"]
            verify(GUARD_CLIENT_KEY.public_key(), "guard-request-v1", body, request["signature"])
            command, args, nonce = body["command"], body["args"], body["nonce"]
            if (set(body) != {"command", "args", "nonce"} or type(nonce) is not str
                    or len(nonce) != 64 or nonce in seen):
                raise ValueError("invalid or reused guardian nonce")
            seen.add(nonce)
            if command == "stop":
                return
            if command == "get":
                result = state
            elif command == "advance":
                old, new = (tuple(value) for value in args)
                ok = state == old
                if ok:
                    state = new
                result = ok
            elif command == "stall":
                # The test terminates this process after the client times out.
                conn.recv_bytes(4096)
                continue
            elif command == "late":
                if not release_late.wait(5):
                    return
                result = state
            else:
                return
            response = {"nonce": nonce, "result": result}
            conn.send_bytes(json.dumps(
                {"body": response, "signature": sign(GUARD_KEY, "guard-response-v1", response)}
            ).encode("utf-8"))
    except (EOFError, BrokenPipeError, ValueError, KeyError, TypeError):
        pass
    finally:
        conn.close()


class Guardian:
    def __init__(self, conn, timeout=1.5):
        self.conn = conn
        self.timeout = timeout
        self.failed = False

    def request(self, command, args=None):
        if self.failed:
            raise RuntimeError("guardian IPC unavailable")
        try:
            nonce = secrets.token_hex(32)
            body = {"command": command, "args": args, "nonce": nonce}
            self.conn.send_bytes(json.dumps(
                {"body": body, "signature": sign(GUARD_CLIENT_KEY, "guard-request-v1", body)}
            ).encode("utf-8"))
            if not self.conn.poll(self.timeout):
                raise TimeoutError("guardian IPC timed out")
            response = json.loads(self.conn.recv_bytes(4096))
            if type(response) is not dict or set(response) != {"body", "signature"}:
                raise ValueError("invalid guardian response")
            result = response["body"]
            if type(result) is not dict or set(result) != {"nonce", "result"} or result["nonce"] != nonce:
                raise ValueError("wrong guardian response nonce")
            verify(GUARD_KEY.public_key(), "guard-response-v1", result, response["signature"])
            return result["result"]
        except (OSError, EOFError, TimeoutError, ValueError, KeyError, TypeError) as exc:
            # Never consume a late response as the reply to a later request.
            self.failed = True
            raise RuntimeError("guardian IPC unavailable") from exc

    def get(self):
        result = self.request("get")
        if type(result) is not list or len(result) != 2:
            self.failed = True
            raise RuntimeError("invalid guardian state")
        return tuple(result)

    def advance(self, old, new):
        return self.request("advance", (old, new))


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography not installed")
class TrustTest(unittest.TestCase):
    def setUp(self):
        temp_root = "/tmp/opencode" if os.path.isdir("/tmp/opencode") else None
        self.tmp = tempfile.TemporaryDirectory(dir=temp_root)
        self.addCleanup(self.tmp.cleanup)
        ctx = multiprocessing.get_context("spawn")
        self.conn, child = ctx.Pipe()
        self.release_late = ctx.Event()
        self.process = ctx.Process(target=guardian_process, args=(child, self.release_late))
        self.process.start()
        child.close()
        self.addCleanup(self.cleanup_process)
        self.guardian = Guardian(self.conn)
        self.witness = Witness.create(self.tmp.name, self.guardian)
        self.addCleanup(self.close_witness)
        self.operation = {"actor": ACTOR, "db": DATABASE, "action": ACTION,
                          "id": "synthetic-1", "version": 0, "head": GENESIS,
                          "audience": AUDIENCE, "data": DATA}

    def close_witness(self):
        if self.witness is not None:
            self.witness.close()
            self.witness = None

    def cleanup_process(self):
        if self.process.is_alive():
            try:
                body = {"command": "stop", "args": None, "nonce": secrets.token_hex(32)}
                self.conn.send_bytes(json.dumps(
                    {"body": body, "signature": sign(GUARD_CLIENT_KEY, "guard-request-v1", body)}
                ).encode("utf-8"))
            except (OSError, EOFError):
                pass
            self.process.join(1)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(2)
        if self.process.is_alive():
            self.process.kill()
            self.process.join(2)
        self.conn.close()
        self.process.close()

    def submit(self, op):
        return self.witness.submit(actor_proof(self.witness.challenge(), op))

    def test_refuses_nonprivate_or_nonfixture_directory_before_open(self):
        public = Path(self.tmp.name) / "public"
        public.mkdir(mode=0o755)
        public.chmod(0o755)
        for directory in (Path(tempfile.gettempdir()), public):
            with self.subTest(directory=directory), \
                 mock.patch("memoire.trust_interface_experimental.os.open") as opener:
                with self.assertRaises(ValueError):
                    Witness.create(directory, self.guardian)
                opener.assert_not_called()

    def restart(self):
        self.close_witness()
        self.witness = Witness(self.tmp.name, self.guardian)

    def test_lost_response_restart_replay_conflict(self):
        old_challenge = self.witness.challenge()
        receipt = self.submit(self.operation)  # Simulate lost response.
        verify(WITNESS_PUBLIC, "receipt-v1", receipt["body"], receipt["signature"])
        initial_proof = receipt["body"]["proof"]
        self.assertEqual(receipt["body"]["head"], event(initial_proof))
        verify(ACTOR_PUBLIC, "actor-v1", initial_proof["payload"], initial_proof["signature"])
        verify(WITNESS_PUBLIC, "challenge-v1", initial_proof["payload"]["challenge"]["body"],
               initial_proof["payload"]["challenge"]["signature"])
        self.restart()
        with self.assertRaises(ValueError):
            self.witness.submit(actor_proof(old_challenge, self.operation))
        retry = actor_proof(self.witness.challenge(), self.operation)
        self.assertNotEqual(retry, initial_proof)
        self.assertEqual(self.witness.submit(retry), receipt)
        conflict = dict(self.operation, version=1, head=receipt["body"]["head"])
        with self.assertRaises(ValueError):
            self.submit(conflict)
        self.assertEqual(self.witness.db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 1)
        self.assertEqual(self.guardian.get(), (1, receipt["body"]["head"]))
        self.assertEqual(os.stat(Path(self.tmp.name) / FILENAME).st_mode & 0o777, 0o600)

    def test_tampered_stored_actor_proof_fails_closed(self):
        self.submit(self.operation)
        row = self.witness.db.execute("SELECT receipt FROM receipts").fetchone()
        receipt = json.loads(row[0])
        receipt["body"]["proof"]["signature"] = "00" * 64
        # Even a newly signed receipt cannot conceal a forged actor proof.
        receipt["body"]["head"] = event(receipt["body"]["proof"])
        receipt["signature"] = sign(WITNESS_KEY, "receipt-v1", receipt["body"])
        self.witness.db.execute("UPDATE receipts SET receipt=?", (json.dumps(receipt),))
        self.witness.db.commit()
        with self.assertRaises(RuntimeError):
            self.witness.challenge()

    def test_tampered_old_event_breaks_full_history(self):
        first = self.submit(self.operation)
        second_op = dict(self.operation, id="synthetic-2", version=1,
                         head=first["body"]["head"])
        self.submit(second_op)
        row = self.witness.db.execute("SELECT receipt FROM receipts WHERE id='synthetic-1'").fetchone()
        receipt = json.loads(row[0])
        # A separately valid proof changes the old event head, breaking its successor.
        new_proof = actor_proof(self.witness.challenge(), self.operation)
        receipt["body"]["proof"] = new_proof
        receipt["body"]["head"] = event(new_proof)
        receipt["signature"] = sign(WITNESS_KEY, "receipt-v1", receipt["body"])
        self.witness.db.execute("UPDATE receipts SET receipt=? WHERE id='synthetic-1'",
                                (json.dumps(receipt),))
        self.witness.db.commit()
        with self.assertRaises(RuntimeError):
            self.submit(dict(second_op, id="synthetic-1"))

    def test_actor_checks_challenge_and_operation_before_signing(self):
        challenge = self.witness.challenge()
        bad = copy.deepcopy(challenge)
        bad["body"]["nonce"] = "a" * 64
        with self.assertRaises(ValueError):
            actor_proof(bad, self.operation)
        bad = copy.deepcopy(challenge)
        bad["signature"] = sign(ACTOR_KEY, "challenge-v1", bad["body"])
        with self.assertRaises(ValueError):
            actor_proof(bad, self.operation)
        bad = copy.deepcopy(challenge)
        bad["body"]["audience"] = "other"
        with self.assertRaises(ValueError):
            actor_proof(bad, self.operation)
        with self.assertRaises(ValueError):
            actor_proof(challenge, dict(self.operation, data="private-data"))
        proof = actor_proof(challenge, self.operation)
        tampered = copy.deepcopy(proof)
        tampered["payload"]["operation"]["db"] = "other"
        with self.assertRaises(ValueError):
            self.witness.submit(tampered)
        self.witness.submit(proof)
        with self.assertRaises(ValueError):
            self.witness.submit(proof)

    def test_new_challenge_invalidates_previous_one(self):
        old = self.witness.challenge()
        latest = self.witness.challenge()
        with self.assertRaises(ValueError):
            self.witness.submit(actor_proof(old, self.operation))
        receipt = self.witness.submit(actor_proof(latest, self.operation))
        self.assertEqual(receipt["body"]["version"], 1)

    def test_precommit_divergence_and_restart_rejected(self):
        self.guardian.advance((0, GENESIS), (1, "a" * 64))
        with self.assertRaises(RuntimeError):
            self.witness.challenge()
        self.close_witness()
        with self.assertRaises(RuntimeError):
            Witness(self.tmp.name, self.guardian)
        with closing(sqlite3.connect(Path(self.tmp.name) / FILENAME)) as db:
            self.assertEqual(db.execute("SELECT version, head FROM state").fetchone(), (0, GENESIS))

    def test_witness_history_rollback_against_live_guardian_is_rejected(self):
        self.submit(self.operation)
        self.close_witness()
        with closing(sqlite3.connect(Path(self.tmp.name) / FILENAME)) as db, db:
            db.execute("DELETE FROM receipts")
            db.execute("UPDATE state SET version=0, head=? WHERE singleton=1", (GENESIS,))
        with self.assertRaisesRegex(RuntimeError, "divergence"):
            Witness(self.tmp.name, self.guardian)

    def test_simultaneous_guardian_and_witness_rollback_is_not_detectable(self):
        self.submit(self.operation)
        self.close_witness()
        with closing(sqlite3.connect(Path(self.tmp.name) / FILENAME)) as db, db:
            db.execute("DELETE FROM receipts")
            db.execute("UPDATE state SET version=0, head=? WHERE singleton=1", (GENESIS,))
        # A newly started in-memory guardian has also forgotten its previous state.
        with self.assertRaises(RuntimeError):
            self.guardian.request("stop")
        self.process.join(3)
        self.assertFalse(self.process.is_alive())
        self.conn.close()
        self.process.close()
        ctx = multiprocessing.get_context("spawn")
        self.conn, child = ctx.Pipe()
        self.release_late = ctx.Event()
        self.process = ctx.Process(target=guardian_process, args=(child, self.release_late))
        self.process.start()
        child.close()
        self.guardian = Guardian(self.conn)
        self.witness = Witness(self.tmp.name, self.guardian)
        challenge = self.witness.challenge()
        self.assertEqual(challenge["body"]["audience"], AUDIENCE)

    def test_postcommit_divergence_rejected(self):
        class BadGuardian:
            def get(self):
                return (0, GENESIS)
            def advance(self, old, new):
                return True
        self.close_witness()
        self.witness = Witness(self.tmp.name, BadGuardian())
        with self.assertRaises(RuntimeError):
            self.submit(self.operation)
        with self.assertRaises(RuntimeError):
            self.witness.challenge()
        self.close_witness()
        with self.assertRaises(RuntimeError):
            Witness(self.tmp.name, BadGuardian())

    def test_guardian_absent_and_timeout(self):
        self.guardian.timeout = 0.1
        with self.assertRaises(RuntimeError):
            self.guardian.request("stall")
        with self.assertRaises(RuntimeError):
            self.witness.challenge()
        self.close_witness()
        with self.assertRaises(RuntimeError):
            Witness(self.tmp.name, self.guardian)

    def test_guardian_process_stopped(self):
        with self.assertRaises(RuntimeError):
            self.guardian.request("stop")
        self.process.join(3)
        self.assertFalse(self.process.is_alive())
        with self.assertRaises(RuntimeError):
            self.witness.challenge()
        with self.assertRaises(RuntimeError):
            self.guardian.get()

    def test_timeout_does_not_consume_late_reply(self):
        self.guardian.timeout = 0.1
        with self.assertRaises(RuntimeError):
            self.guardian.request("late")
        self.release_late.set()
        self.assertTrue(self.conn.poll(3), "late reply did not arrive")
        with self.assertRaises(RuntimeError):
            self.guardian.get()
        # The proxy did not consume the old reply.
        self.assertTrue(self.conn.poll(0))
        response = json.loads(self.conn.recv_bytes(4096))
        self.assertEqual(response["body"]["result"], [0, GENESIS])
        verify(GUARD_KEY.public_key(), "guard-response-v1", response["body"], response["signature"])
        with self.assertRaises(RuntimeError):
            self.witness.challenge()

    def test_guardian_rejects_spoofed_client(self):
        body = {"command": "get", "args": None, "nonce": "0" * 64}
        self.conn.send_bytes(json.dumps(
            {"body": body, "signature": sign(ACTOR_KEY, "guard-request-v1", body)}
        ).encode("utf-8"))
        self.process.join(3)
        self.assertFalse(self.process.is_alive())
        with self.assertRaises(RuntimeError):
            self.witness.challenge()

    def test_guardian_rejects_replayed_request(self):
        body = {"command": "get", "args": None, "nonce": secrets.token_hex(32)}
        request = {"body": body, "signature": sign(GUARD_CLIENT_KEY, "guard-request-v1", body)}
        self.conn.send_bytes(json.dumps(request).encode("utf-8"))
        self.assertTrue(self.conn.poll(3))
        response = json.loads(self.conn.recv_bytes(4096))
        self.assertEqual(response["body"]["nonce"], body["nonce"])
        verify(GUARD_KEY.public_key(), "guard-response-v1", response["body"], response["signature"])
        self.conn.send_bytes(json.dumps(request).encode("utf-8"))
        self.process.join(3)
        self.assertFalse(self.process.is_alive())
        with self.assertRaises(RuntimeError):
            self.witness.challenge()

    def test_guardian_rejects_spoof_and_old_response(self):
        class FakeConnection:
            def __init__(self, mode):
                self.mode = mode
                self.request = None
            def send_bytes(self, request):
                self.request = json.loads(request)
            def poll(self, timeout):
                return True
            def recv_bytes(self, maximum):
                nonce = self.request["body"]["nonce"]
                if self.mode == "old":
                    nonce = "0" * 64 if nonce != "0" * 64 else "1" * 64
                body = {"nonce": nonce, "result": (0, GENESIS)}
                key = ACTOR_KEY if self.mode == "spoof" else GUARD_KEY
                return json.dumps(
                    {"body": body, "signature": sign(key, "guard-response-v1", body)}
                ).encode("utf-8")
        for mode in ("old", "spoof"):
            proxy = Guardian(FakeConnection(mode))
            with self.subTest(mode=mode):
                with self.assertRaises(RuntimeError):
                    proxy.get()
                with self.assertRaises(RuntimeError):
                    proxy.get()

    def test_no_server_integration(self):
        root = Path(__file__).resolve().parents[1]
        self.assertNotIn("trust_interface_experimental", (root / "mcp_server.py").read_text())


if __name__ == "__main__":
    unittest.main()
