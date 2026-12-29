"""Tests de lecture de clé sur des descripteurs synthétiques."""
import os
import importlib.util
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from memoire.key import read_encryption_key


class KeyDescriptorTests(unittest.TestCase):
    def test_reads_32_bytes_from_pipe(self):
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, bytes(range(32)))
            os.close(write_fd)
            write_fd = -1
            self.assertEqual(read_encryption_key(read_fd), bytes(range(32)))
        finally:
            os.close(read_fd)
            if write_fd != -1:
                os.close(write_fd)

    @unittest.skipUnless(importlib.util.find_spec("sqlcipher3"), "SQLCipher facultatif indisponible")
    def test_cli_encrypted_roundtrip_with_inherited_fd(self):
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "encrypted.db"

            def invoke(key, command):
                read_fd, write_fd = os.pipe()
                try:
                    os.write(write_fd, key)
                    os.close(write_fd)
                    write_fd = -1
                    return subprocess.run(
                        [sys.executable, "memoire.py", "--db", str(db),
                         "--project", "test", "--encrypted-key-fd", str(read_fd), *command],
                        cwd=root, pass_fds=(read_fd,), capture_output=True, text=True,
                    )
                finally:
                    os.close(read_fd)
                    if write_fd != -1:
                        os.close(write_fd)

            key = bytes(range(32))
            created = invoke(key, ["add", "Fait synthétique chiffré"])
            self.assertEqual(created.returncode, 0, created.stderr)
            read = invoke(key, ["recent", "--json"])
            self.assertEqual(read.returncode, 0, read.stderr)
            self.assertIn("Fait synthétique chiffré", read.stdout)
            audit = invoke(key, ["audit"])
            self.assertEqual(audit.returncode, 0, audit.stderr)
            self.assertEqual(json.loads(audit.stdout)[0]["action"], "save")
            self.assertNotIn("Fait synthétique chiffré", audit.stdout)
            wrong = invoke(bytes(reversed(range(32))), ["recent"])
            self.assertNotEqual(wrong.returncode, 0)
            self.assertNotIn(key.hex(), wrong.stderr)
            with closing(sqlite3.connect(db)) as con:
                with self.assertRaises(sqlite3.DatabaseError):
                    con.execute("SELECT * FROM sqlite_master").fetchall()

    def test_rejects_standard_and_short_descriptors(self):
        for fd in (0, 1, 2):
            with self.assertRaises(ValueError):
                read_encryption_key(fd)
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"short")
        os.close(write_fd)
        try:
            with self.assertRaises(ValueError):
                read_encryption_key(read_fd)
        finally:
            os.close(read_fd)
