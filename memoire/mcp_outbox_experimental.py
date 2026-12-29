"""Disposable synthetic MCP experiment. Not connected to the production server.

The caller supplies generated test keys and a private IPC exchange to a separate
witness. Same-host processes do not provide an independent trust domain or
rollback protection. Never use real keys, identities, or data.
"""
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from memoire import witness_chain_experimental as chain
from memoire.outbox_experimental import OutboxClient, Uncertain


def build_synthetic_server(directory, actor_private, witness_public, exchange, *, hook=None):
    """Create an isolated test server; hook and exchange are never MCP tools.

    The private directory must be a caller-created temporary directory, and the
    witness public key is pinned by the caller, not obtained from the witness.
    """
    root = Path(directory)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise ValueError("invalid synthetic directory")
    root = root.resolve()
    if not root.is_relative_to(Path(tempfile.gettempdir()).resolve()):
        raise ValueError("synthetic directory must be temporary")
    if root == Path(tempfile.gettempdir()).resolve() or root.stat().st_mode & 0o077:
        raise ValueError("private synthetic directory required")
    client = OutboxClient(str(root / "synthetic-client.db"), actor_private, witness_public, exchange)
    server = FastMCP("synthetic-outbox-only")

    def status(request_id):
        record = client.lookup(request_id)
        if record is None:
            return {"state": "absent", "action": None, "receipt": None}
        return {"state": record["outcome"], "action": record["event"]["body"]["action"],
                "receipt": record["receipt"]}

    def after_error(request_id, action):
        try:
            result = status(request_id)
        except Exception:
            return {"error": "UNAVAILABLE"}
        if result["state"] == "absent" or result["action"] != action:
            return {"error": "REJECTED"}
        return result

    @server.tool()
    def synth_submit(id: str, action: str) -> dict:
        """Submit a fixed synthetic action using a stable 32-byte hex ID."""
        if not chain.valid_hex(id) or action not in (chain.ACTION, chain.ALT_ACTION):
            return {"error": "INVALID_ARGUMENT"}
        try:
            receipt = client.append(id, action=action, hook=hook)
            return {"state": "confirmed", "action": action, "receipt": receipt}
        except Uncertain:
            return {"state": "uncertain", "action": action, "receipt": None}
        except chain.WitnessError:
            return after_error(id, action)
        except Exception:
            # A failure at any commit boundary must not be reported as absence.
            result = after_error(id, action)
            return {"error": "UNAVAILABLE"} if result == {"error": "REJECTED"} else result

    @server.tool()
    def synth_status(id: str) -> dict:
        """Read the verified local status of a synthetic ID; does not retry."""
        if not chain.valid_hex(id):
            return {"error": "INVALID_ARGUMENT"}
        try:
            return status(id)
        except Exception:
            return {"error": "UNAVAILABLE"}

    return server
