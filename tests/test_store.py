"""Tests de la mémoire partagée compressée (stockage, recherche, compression)."""
from __future__ import annotations

import tempfile
import unittest
import os
import stat
from pathlib import Path

from memoire.store import DEFAULT_MOTD, MemoryStore, _pack, _unpack, contains_secret


class CompressionTests(unittest.TestCase):
    def test_roundtrip_pack_modes(self):
        for text in ("court", "Décision : " + ("mémoire compressée " * 400), "x" * 5000):
            blob, raw_len, mode = _pack({"c": text, "t": ["a"]})
            self.assertEqual(blob[0], mode)
            self.assertLessEqual(len(blob), raw_len + 1)
            self.assertEqual(_unpack(blob)["c"], text)

    def test_secret_detection(self):
        self.assertTrue(contains_secret("-----BEGIN PRIVATE KEY----- abc"))
        self.assertTrue(contains_secret("sk-" + "a1B2" * 8))
        self.assertFalse(contains_secret("Décision : utiliser SQLite compressé"))


class MemoryStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "memoire.db")
        self.store = MemoryStore(self.db, default_project="/projets/alpha")

    def tearDown(self):
        self.tmp.cleanup()

    def test_save_search_diacritics_tags(self):
        rec = self.store.save(
            "Décision : la mémoire partagée utilise SQLite avec compression LZMA et zlib adaptative.",
            summary="Stockage compact", tags=["Architecture", "stockage"], kind="decision", importance=5, source="agent1",
        )
        self.assertEqual(rec["ref"], "M-000001")
        self.assertEqual(rec["scope"], "project")
        self.assertEqual(rec["project"], "/projets/alpha")
        self.assertEqual(rec["tags"], ["architecture", "stockage"])
        self.assertFalse(rec["deduplicated"])
        # Recherche insensible aux accents et aux majuscules
        res = self.store.search("memoire compressee sqlite", project="/projets/alpha")
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["ref"], "M-000001")
        self.assertIn("excerpt", res[0])
        # Recherche par tag
        res = self.store.search("stockage", project="/projets/alpha", tags=["architecture"])
        self.assertEqual(len(res), 1)
        # Filtre de type
        self.assertEqual(len(self.store.search("sqlite", project="/projets/alpha", kind="note")), 0)
        self.assertEqual(len(self.store.search("sqlite", project="/projets/alpha", kind="decision")), 1)

    def test_dedup_and_merge(self):
        a = self.store.save("Fait identique", tags=["a"], importance=2)
        b = self.store.save("Fait identique", tags=["b"], importance=4, summary="Résumé ajouté")
        self.assertTrue(b["deduplicated"])
        self.assertEqual(a["id"], b["id"])
        self.assertEqual(b["tags"], ["a", "b"])
        self.assertEqual(b["summary"], "Résumé ajouté")
        self.assertEqual(b["importance"], 4)
        self.assertEqual(len(self.store.recent(limit=10)), 1)

    def test_project_isolation_and_global(self):
        self.store.save("Fait du projet alpha", project="/projets/alpha", tags=["alpha"])
        self.store.save("Fait du projet beta", project="/projets/beta", tags=["beta"])
        self.store.save("Règle globale pour tous", scope="global", tags=["global"])
        alpha = {r["content"] for r in self.store.recent(limit=10, project="/projets/alpha")}
        self.assertIn("Fait du projet alpha", alpha)
        self.assertNotIn("Fait du projet beta", alpha)
        self.assertIn("Règle globale pour tous", alpha)
        beta = {r["content"] for r in self.store.recent(limit=10, project="/projets/beta")}
        self.assertIn("Fait du projet beta", beta)
        self.assertNotIn("Fait du projet alpha", beta)
        self.assertIn("Règle globale pour tous", beta)
        # Recherche texte multi-termes (OR) : global remonte aussi
        glob = {r["content"] for r in self.store.search("regle globale", project="/projets/alpha", limit=10)}
        self.assertIn("Règle globale pour tous", glob)
        self.assertNotIn("Fait du projet beta", glob)
        self.assertEqual(self.store.get(1, project="/projets/beta"), None)

    def test_compression_stats_and_compact(self):
        for i in range(4):
            self.store.save(("Convention de développement : " + "les agents écrivent des tranches légères testées. " * 80) + f"#{i}",
                            tags=["convention"], kind="convention", importance=4)
        st = self.store.stats(project="/projets/alpha")
        self.assertEqual(st["entries_active"], 4)
        self.assertGreater(st["json_uncompressed_bytes"], st["payload_bytes"])
        self.assertGreater(st["compression_ratio"], 2.0)
        self.assertEqual(sum(st["modes"].values()), 4)
        self.assertIn(st["modes"], [st["modes"]])
        comp = self.store.compact()
        self.assertEqual(comp["integrity"], "ok")
        self.assertGreater(comp["db_size_bytes"], 0)
        self.assertEqual(comp["entries_active"], 4)

    def test_get_forget_and_context(self):
        r1 = self.store.save("Décision importante : ne jamais stocker de secret dans la mémoire.", kind="decision", tags=["sécurité"])
        r2 = self.store.save("Autre note sans rapport : configuration du serveur local.", kind="note", tags=["divers"])
        got = self.store.get(r1["ref"], project="/projets/alpha")
        self.assertIsNotNone(got)
        self.assertEqual(got["use_count"], 1)
        ctx = self.store.context("secret memoire", project="/projets/alpha", max_chars=600)
        self.assertIn("Mémoire partagée", ctx)
        self.assertIn(r1["ref"], ctx)
        self.assertNotIn(r2["ref"], ctx)
        self.assertLessEqual(len(ctx), 620)
        empty = self.store.context("terme-inexistant-xyz", project="/projets/alpha")
        self.assertIn("Aucune mémoire", empty)
        self.assertTrue(self.store.forget(r1["id"], project="/projets/alpha")["forgotten"])
        self.assertIsNone(self.store.get(r1["ref"], project="/projets/alpha"))
        self.assertEqual(len(self.store.search("secret", project="/projets/alpha")), 0)
        self.assertFalse(self.store.forget(r2["id"], project="/projets/alpha", hard=True)["forgotten"] is False)
        self.assertEqual(self.store.stats()["entries_active"], 0)

    def test_motd_always_in_context_and_customizable(self):
        self.assertEqual(self.store.get_motd(), DEFAULT_MOTD)
        self.assertIn("confirmations", DEFAULT_MOTD)
        self.assertIn("affirmations", DEFAULT_MOTD)
        self.assertIn("Julien", DEFAULT_MOTD)
        ctx = self.store.context("", project="/projets/alpha", max_chars=1200)
        self.assertTrue(ctx.startswith("## MOTD"))
        self.assertIn("confirmations", ctx)
        self.assertIn("Aucune mémoire partagée pertinente", ctx)
        # Un MOTD personnalisé remplace le défaut et reste en tête même avec des souvenirs
        custom = "MOTD test : ne consigner que les faits nouveaux."
        self.assertEqual(self.store.set_motd(custom), custom)
        self.assertEqual(self.store.get_motd(), custom)
        self.store.save("Fait durable sur le MOTD", tags=["motd"])
        ctx2 = self.store.context("motd", project="/projets/alpha", max_chars=1200)
        self.assertTrue(ctx2.startswith("## MOTD"))
        self.assertIn(custom, ctx2)
        self.assertIn("Fait durable sur le MOTD", ctx2)
        # Texte vide → retour au MOTD par défaut
        self.assertEqual(self.store.set_motd(""), DEFAULT_MOTD)
        with self.assertRaises(ValueError):
            self.store.set_motd("x" * 1001)

    def test_validation_secrets_scope(self):
        with self.assertRaises(ValueError):
            self.store.save("")
        with self.assertRaises(ValueError):
            self.store.save("token " + "sk-" + "Z9" * 20)
        with self.assertRaises(ValueError):
            self.store.save("Fait sans projet", scope="project", project="")
        with self.assertRaises(ValueError):
            self.store.save("Fait", scope="invalide")
        rec = self.store.save("Fait global", scope="global")
        self.assertEqual(rec["project"], "")
        self.assertEqual(len(self.store.search("global", project="/projets/alpha")), 1)

    def test_sensitive_fields_rejected_without_writing(self):
        examples = [
            "sk-" + "A1" * 16,
            "AKIA" + "A1" * 8,
            "password=synthetic-value",
            "password=hunter2",
            "postgresql://testuser:testpass@localhost/testdb",
            "Bearer " + "x" * 24,
            "person@example.invalid",
            "FR76 3000 6000 0112 3456 7890 189",
            "+33 6 12 34 56 78",
        ]
        self.store.save("Fait existant")
        for value in examples:
            for field in ("content", "summary", "source", "tags"):
                with self.subTest(field=field, example=value[:8]):
                    kwargs = {"content": "Fait existant"}
                    kwargs[field] = [value] if field == "tags" else value
                    with self.assertRaises(ValueError) as error:
                        self.store.save(**kwargs)
                    self.assertNotIn(value, str(error.exception))
        self.assertEqual(len(self.store.recent()), 1)
        self.assertEqual(self.store.recent()[0]["source"], "")
        self.assertEqual(self.store.save("Autre fait", tags="un,deux")["tags"], ["un", "deux"])

    def test_sensitive_tags_and_source_before_and_after_normalization(self):
        for field in ("tags", "source"):
            for value in ("  AKIA" + "A1" * 8 + "  ", "  Password = hunter2  "):
                with self.subTest(field=field, value=value[:12]):
                    kwargs = {field: [value] if field == "tags" else value}
                    with self.assertRaises(ValueError) as error:
                        self.store.save("Fait neutre", **kwargs)
                    self.assertNotIn(value.strip(), str(error.exception))
        # Les espaces et la casse ne doivent pas empêcher le refus.
        with self.assertRaises(ValueError):
            self.store.save("Fait neutre", tags=["  PERSON@EXAMPLE.INVALID  "])

    @unittest.skipUnless(os.name == "posix", "permissions POSIX")
    def test_initialization_permissions(self):
        parent = Path(self.tmp.name) / "existing"
        parent.mkdir(mode=0o755)
        parent.chmod(0o755)
        db = parent / "new.db"
        old_umask = os.umask(0)
        try:
            MemoryStore(db, default_project="test")
            nested = parent / "new" / "nested" / "other.db"
            MemoryStore(nested, default_project="test")
        finally:
            os.umask(old_umask)
        self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(db.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(nested.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(nested.parent.parent.stat().st_mode), 0o700)
        db.chmod(0o640)
        before = db.read_bytes()
        with self.assertRaises(PermissionError):
            MemoryStore(db, default_project="test")
        self.assertEqual(stat.S_IMODE(db.stat().st_mode), 0o640)
        self.assertEqual(db.read_bytes(), before)
        db.chmod(0o600)
        MemoryStore(db, default_project="test")


if __name__ == "__main__":
    unittest.main()
