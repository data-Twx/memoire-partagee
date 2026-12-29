"""MCP-only synthetic experiment; all keys and databases are disposable."""
import asyncio
import json
import multiprocessing
import os
import secrets
import sqlite3
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    from memoire import witness_chain_experimental as chain
    from memoire.mcp_outbox_experimental import build_synthetic_server
    from memoire.outbox_experimental import OutboxWitness
except ImportError:
    Ed25519PrivateKey = None


def raw_private(key):
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())


def raw_public(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def signer_process(pipe, key_path):
    key = Ed25519PrivateKey.from_private_bytes(Path(key_path).read_bytes())
    pipe.send(raw_public(key.public_key()))
    while True:
        message = pipe.recv()
        if message is None:
            break
        # Sign only the fixed event schema, never an arbitrary client payload.
        try:
            body = json.loads(message)
            chain.check_event(body)
            if chain.canonical(body) != message:
                raise ValueError()
            pipe.send(key.sign(message))
        except Exception:
            pipe.send(None)
    pipe.close()


def witness_process(pipe, path, actor_public, key_path, stop_at):
    key = Ed25519PrivateKey.from_private_bytes(Path(key_path).read_bytes())
    def hook(stage):
        if stage == stop_at:
            os._exit(24)
    witness = OutboxWitness(path, Ed25519PublicKey.from_public_bytes(actor_public), key, hook)
    pipe.send("ready")
    while True:
        try:
            event = pipe.recv()
        except EOFError:
            break
        if event is None:
            break
        try:
            pipe.send(("ok", witness.exchange(event)))
        except Exception:
            pipe.send(("error", None))
    pipe.close()


class SignerProxy:
    def __init__(self, pipe, public):
        self.pipe, self.public, self.lock = pipe, public, threading.Lock()

    def public_key(self):
        return self.public

    def sign(self, data):
        with self.lock:
            self.pipe.send(data)
            if not self.pipe.poll(5):
                raise TimeoutError()
            signature = self.pipe.recv()
        if signature is None:
            raise ValueError("synthetic signing rejected")
        return signature


class Harness:
    def __init__(self, directory, stop_at=None, hook=None):
        self.root = Path(directory)
        self.ctx = multiprocessing.get_context("spawn")
        self.actor_pipe, child = self.ctx.Pipe()
        self.actor = self.ctx.Process(target=signer_process, args=(child, str(self.root / "actor.key")))
        self.actor.start()
        child.close()
        if not self.actor_pipe.poll(10):
            raise TimeoutError("signer startup")
        actor_public = self.actor_pipe.recv()
        self.proxy = SignerProxy(self.actor_pipe, Ed25519PublicKey.from_public_bytes(actor_public))
        self.witness_pipe, child = self.ctx.Pipe()
        self.witness = self.ctx.Process(target=witness_process, args=(
            child, str(self.root / "synthetic-witness.db"), actor_public,
            str(self.root / "witness.key"), stop_at))
        self.witness.start()
        child.close()
        if not self.witness_pipe.poll(10) or self.witness_pipe.recv() != "ready":
            raise TimeoutError("witness startup")
        witness_key = Ed25519PublicKey.from_public_bytes((self.root / "witness.pub").read_bytes())
        self.lock = threading.Lock()
        self.server = build_synthetic_server(self.root, self.proxy, witness_key, self.exchange, hook=hook)

    def exchange(self, event):
        with self.lock:
            self.witness_pipe.send(event)
            if not self.witness_pipe.poll(5):
                raise TimeoutError()
            state, response = self.witness_pipe.recv()
        if state != "ok":
            raise ValueError("synthetic witness rejected")
        return response

    def close(self):
        for process, pipe in ((self.actor, self.actor_pipe), (self.witness, self.witness_pipe)):
            if process.is_alive():
                try:
                    pipe.send(None)
                except (OSError, EOFError):
                    pass
                process.join(3)
            if process.is_alive():
                process.terminate()
                process.join(3)
            pipe.close()


def setup_keys(root):
    actor, witness = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    for name, data in (("actor.key", raw_private(actor)), ("witness.key", raw_private(witness)),
                       ("witness.pub", raw_public(witness.public_key()))):
        path = Path(root) / name
        path.write_bytes(data)
        path.chmod(0o600)


async def call(server, name, args):
    result = await server.call_tool(name, args)
    if isinstance(result, dict):
        return result
    return json.loads(result[0].text)


@unittest.skipIf(Ed25519PrivateKey is None, "cryptography or MCP SDK unavailable")
class SyntheticMCPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        setup_keys(self.temp.name)
        self.harness = None
        self.addCleanup(self.stop)

    def stop(self):
        if self.harness:
            self.harness.close()
            self.harness = None

    def start(self, **kwargs):
        self.harness = Harness(self.temp.name, **kwargs)
        return self.harness

    def call(self, name, **args):
        return asyncio.run(call(self.harness.server, name, args))

    def counts(self):
        result = []
        for file, table in (("synthetic-client.db", "effects"), ("synthetic-client.db", "receipts"),
                            ("synthetic-witness.db", "receipts")):
            with closing(sqlite3.connect(str(Path(self.temp.name) / file))) as db:
                result.append(db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0])
        return tuple(result)

    def test_direct_and_rejection(self):
        h = self.start()
        request_id = secrets.token_hex(32)
        self.assertEqual(self.call("synth_status", id=request_id)["state"], "absent")
        self.assertEqual(self.call("synth_submit", id=request_id, action="free text"),
                         {"error": "INVALID_ARGUMENT"})
        self.assertEqual(self.call("synth_status", id="secret"), {"error": "INVALID_ARGUMENT"})
        result = self.call("synth_submit", id=request_id, action=chain.ACTION)
        self.assertEqual(result["state"], "confirmed")
        self.assertEqual(self.call("synth_status", id=request_id), result)
        self.assertEqual(self.call("synth_submit", id=request_id, action=chain.ALT_ACTION),
                         {"error": "REJECTED"})
        self.assertEqual(self.counts(), (1, 1, 1))
        public = Ed25519PublicKey.from_public_bytes((Path(self.temp.name) / "witness.pub").read_bytes())
        self.assertEqual(chain.verify_journal(str(Path(self.temp.name) / "synthetic-client.db"),
                                              h.proxy.public_key(), public)[0], 1)
        self.assertEqual(chain.verify_journal(str(Path(self.temp.name) / "synthetic-witness.db"),
                                              h.proxy.public_key(), public)[0], 1)

    def test_boundaries_and_restart(self):
        for stage in ("before_local_commit", "after_local_commit", "before_confirmation_commit",
                      "after_confirmation"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory:
                old = self.temp.name
                self.temp.name = directory
                try:
                    setup_keys(directory)
                    def hook(actual):
                        if actual == stage:
                            raise RuntimeError("private diagnostic")
                    self.start(hook=hook)
                    request_id = secrets.token_hex(32)
                    result = self.call("synth_submit", id=request_id, action=chain.ACTION)
                    self.assertNotIn("private diagnostic", str(result))
                    expected = ("absent" if stage == "before_local_commit" else
                                "confirmed" if stage == "after_confirmation" else "uncertain")
                    self.assertEqual(self.call("synth_status", id=request_id)["state"], expected)
                    self.stop()
                    self.start()
                    self.assertEqual(self.call("synth_submit", id=request_id, action=chain.ACTION)["state"],
                                     "confirmed")
                    self.assertEqual(self.counts(), (1, 1, 1))
                finally:
                    self.stop()
                    self.temp.name = old

    def test_witness_commit_lost_response_restart(self):
        self.start(stop_at="after_witness_commit")
        request_id = secrets.token_hex(32)
        self.assertEqual(self.call("synth_submit", id=request_id, action=chain.ACTION)["state"], "uncertain")
        self.assertEqual(self.counts(), (1, 0, 1))
        self.stop()
        self.start()
        self.assertEqual(self.call("synth_submit", id=request_id, action=chain.ACTION)["state"], "confirmed")
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_witness_error_after_remote_commit_is_not_reported_as_rejected(self):
        def hook(stage):
            if stage == "before_confirmation_commit":
                raise chain.WitnessError("synthetic post-commit failure")
        self.start(hook=hook)
        request_id = secrets.token_hex(32)
        result = self.call("synth_submit", id=request_id, action=chain.ACTION)
        self.assertEqual(result["state"], "uncertain")
        self.assertEqual(result["action"], chain.ACTION)
        self.assertEqual(self.counts(), (1, 0, 1))
        self.stop()
        self.start()
        self.assertEqual(self.call("synth_submit", id=request_id, action=chain.ACTION)["state"],
                         "confirmed")
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_unsigned_and_forged_witness_rejects(self):
        h = self.start()
        body = {"domain": chain.DOMAIN, "version": chain.VERSION, "db": chain.DB_ID,
                "actor": chain.ACTOR, "action": chain.ACTION, "sequence": 1,
                "previous": chain.GENESIS, "nonce": secrets.token_hex(32)}
        for event in ({"body": body}, chain.sign(Ed25519PrivateKey.generate(), body)):
            with self.assertRaises(ValueError):
                h.exchange(event)
        self.assertEqual(self.counts(), (0, 0, 0))

    def test_conflicting_concurrent_id(self):
        self.start()
        request_id = secrets.token_hex(32)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda action: self.call("synth_submit", id=request_id, action=action),
                                    (chain.ACTION, chain.ALT_ACTION)))
        self.assertEqual(sum(r.get("state") == "confirmed" for r in results), 1)
        self.assertEqual(sum(r.get("error") == "REJECTED" for r in results), 1)
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_stdio_client(self):
        async def scenario():
            params = StdioServerParameters(command=sys.executable,
                    args=[str(Path(__file__).resolve()), "--synthetic-stdio", self.temp.name],
                    cwd=str(ROOT), env=os.environ.copy())
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    self.assertEqual({tool.name for tool in (await session.list_tools()).tools},
                                     {"synth_submit", "synth_status"})
                    request_id = secrets.token_hex(32)
                    result = await session.call_tool("synth_submit", {"id": request_id, "action": chain.ACTION})
                    self.assertEqual(json.loads(result.content[0].text)["state"], "confirmed")
                    result = await session.call_tool("synth_status", {"id": request_id})
                    self.assertEqual(json.loads(result.content[0].text)["state"], "confirmed")
        asyncio.run(scenario())
        self.assertEqual(self.counts(), (1, 1, 1))

    def test_stdio_witness_dies_after_commit_then_restart(self):
        async def scenario():
            request_id = secrets.token_hex(32)
            async def session(mode, retry):
                params = StdioServerParameters(
                    command=sys.executable,
                    args=[str(Path(__file__).resolve()), mode, self.temp.name],
                    cwd=str(ROOT), env=os.environ.copy(),
                )
                async with stdio_client(params) as (read, write):
                    async with ClientSession(read, write) as mcp:
                        await mcp.initialize()
                        if retry:
                            status = await mcp.call_tool("synth_status", {"id": request_id})
                            self.assertEqual(json.loads(status.content[0].text)["state"], "uncertain")
                        result = await mcp.call_tool(
                            "synth_submit", {"id": request_id, "action": chain.ACTION})
                        return json.loads(result.content[0].text)
            first = await session("--synthetic-stdio-witness-crash", False)
            self.assertEqual(first["state"], "uncertain")
            self.assertEqual(self.counts(), (1, 0, 1))
            second = await session("--synthetic-stdio", True)
            self.assertEqual(second["state"], "confirmed")
            self.assertEqual(self.counts(), (1, 1, 1))
        asyncio.run(scenario())

    def test_real_pilot_stays_closed(self):
        import mcp_server
        with self.assertRaises(ValueError):
            mcp_server.build_server(Path(self.temp.name) / "must-not-exist.db", secure_pilot=True)
        self.assertFalse((Path(self.temp.name) / "must-not-exist.db").exists())


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("--synthetic-stdio", "--synthetic-stdio-witness-crash"):
        stop_at = "after_witness_commit" if sys.argv[1] == "--synthetic-stdio-witness-crash" else None
        harness = Harness(sys.argv[2], stop_at=stop_at)
        try:
            harness.server.run(transport="stdio")
        finally:
            harness.close()
    else:
        unittest.main()
