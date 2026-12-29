"""Consultation locale bornée du journal, sur bases synthétiques isolées."""
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent


class AuditCliTests(unittest.TestCase):
    def test_create_and_consult_without_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "database.db"
            args = [sys.executable, "memoire.py", "--db", str(db), "--project", "test"]
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            add = subprocess.run(args + ["add", "contenu synthétique privé"],
                                 cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(add.returncode, 0, add.stderr)
            audit = subprocess.run(args + ["audit", "--limit", "3"],
                                   cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(audit.returncode, 0, audit.stderr)
            events = json.loads(audit.stdout)
            self.assertEqual(len(events), 1)
            self.assertNotIn("contenu synthétique privé", audit.stdout)

    def test_missing_database_is_not_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "missing.db"
            result = subprocess.run([sys.executable, "memoire.py", "--db", str(db), "audit"],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(db.exists())

    def test_legacy_audit_does_not_initialize_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "legacy.db"
            db.touch(mode=0o600)
            with closing(sqlite3.connect(db)) as con, con:
                con.execute("CREATE TABLE entries(id INTEGER PRIMARY KEY)")
                con.execute("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)")
            before = db.read_bytes()
            result = subprocess.run([sys.executable, "memoire.py", "--db", str(db), "audit"],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Journal d'audit absent", result.stderr)
            self.assertEqual(db.read_bytes(), before)

    def test_external_checkpoint_detects_history_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "database.db"
            anchor = Path(tmp) / "independent-checkpoint.json"
            args = [sys.executable, "memoire.py", "--db", str(db), "--project", "test"]
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")

            def invoke(*cmd):
                return subprocess.run(args + list(cmd), cwd=ROOT, env=env,
                                      capture_output=True, text=True)

            self.assertEqual(invoke("add", "Première entrée synthétique").returncode, 0)
            checkpoint = invoke("audit-checkpoint")
            self.assertEqual(checkpoint.returncode, 0, checkpoint.stderr)
            self.assertNotIn("Première entrée synthétique", checkpoint.stdout)
            anchor.write_text(checkpoint.stdout)
            self.assertEqual(invoke("add", "Entrée après ancrage").returncode, 0)
            valid = invoke("audit-verify", str(anchor))
            self.assertEqual(valid.returncode, 0, valid.stderr)
            self.assertTrue(json.loads(valid.stdout)["verified"])
            duplicate = Path(tmp) / "duplicate.json"
            duplicate.write_text('{"version":1,' + checkpoint.stdout.lstrip()[1:])
            rejected = invoke("audit-verify", str(duplicate))
            self.assertEqual(rejected.returncode, 2)
            with closing(sqlite3.connect(db)) as con, con:
                con.execute("UPDATE audit_events SET result='tampered' WHERE id=1")
            invalid = invoke("audit-verify", str(anchor))
            self.assertEqual(invalid.returncode, 1)
            self.assertFalse(json.loads(invalid.stdout)["verified"])
