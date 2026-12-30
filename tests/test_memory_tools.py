"""Tests des outils inspirés d'Artificial Persona : key/pinned/TTL, update, historique, related, stage."""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from memoire.store import MemoryStore


class StoreExtensionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = MemoryStore(str(Path(self.tmp.name) / "memo.db"),
                                 default_project="/projets/alpha")

    def test_key_upsert_pinned_and_history(self):
        first = self.store.save("Fait version 1", tags=["a"], kind="decision", importance=4,
                                key="decision:alpha:stockage", pinned=True)
        self.assertEqual(first["key"], "decision:alpha:stockage")
        self.assertTrue(first["pinned"])
        self.assertEqual(first["history_count"], 0)
        second = self.store.save("Fait version 2", tags=["b"], kind="decision",
                                 key="decision:alpha:stockage")
        self.assertEqual(second["id"], first["id"])
        self.assertTrue(second.get("updated_by_key"))
        self.assertFalse(second["deduplicated"])
        self.assertEqual(second["content"], "Fait version 2")
        self.assertEqual(second["tags"], ["a", "b"])
        self.assertTrue(second["pinned"])  # conservé quand pinned est omis
        self.assertEqual(second["history_count"], 1)
        third = self.store.save("Fait version 2", tags=["c"], kind="decision",
                                key="decision:alpha:stockage", pinned=False)
        self.assertEqual(third["id"], first["id"])
        self.assertFalse(third["pinned"])
        self.assertEqual(third["history_count"], 2)
        hist = self.store.history(first["id"], project="/projets/alpha")
        self.assertIsNotNone(hist)
        self.assertEqual(hist["entry"]["content"], "Fait version 2")
        self.assertEqual(hist["versions"][0]["content"], "Fait version 1")
        self.assertEqual(hist["versions"][1]["pinned"], True)
        self.assertEqual(len(hist["versions"]), 2)

    def test_true_since_and_ttl_validation(self):
        rec = self.store.save("Fait daté", true_since="2026-01-02")
        self.assertEqual(rec["true_since"], "2026-01-02T00:00:00Z")
        with self.assertRaises(ValueError):
            self.store.save("Fait invalide", true_since="pas-une-date")
        with self.assertRaises(ValueError):
            self.store.save("Fait invalide", ttl_days=-1)
        with self.assertRaises(ValueError):
            self.store.save("Fait invalide", ttl_days=99999)
        with self.assertRaises(ValueError):
            self.store.save("Fait invalide", pinned="oui")
        with self.assertRaises(ValueError):
            self.store.save("Fait invalide", key="x" * 121)

    def test_expiry_filtering_and_pinned_priority(self):
        expiring = self.store.save("alpha sujet expirant", ttl_days=1)
        self.assertTrue(expiring["expires_at"])
        plain = self.store.save("alpha sujet permanent", ttl_days=0, kind="note")
        self.assertEqual(plain["expires_at"], "")
        pinned = self.store.save("alpha sujet prioritaire", pinned=True)
        self.assertTrue(pinned["pinned"])
        # Sans as_of futur, les entrées non expirées sont visibles.
        found = self.store.search("alpha", project="/projets/alpha", limit=10)
        self.assertEqual({r["id"] for r in found}, {expiring["id"], plain["id"], pinned["id"]})
        # La mémoire épinglée passe en premier à score comparable.
        self.assertEqual(found[0]["id"], pinned["id"])
        past = self.store.search("alpha", project="/projets/alpha", as_of="2000-01-01")
        self.assertEqual(past, [])
        future = self.store.search("alpha", project="/projets/alpha", as_of="2099-01-01")
        self.assertNotIn(expiring["id"], {r["id"] for r in future})
        self.assertIn(plain["id"], {r["id"] for r in future})
        all_future = self.store.search("alpha", project="/projets/alpha", as_of="2099-01-01",
                                       include_expired=True)
        self.assertIn(expiring["id"], {r["id"] for r in all_future})
        self.assertEqual(self.store.search("alpha", project="/projets/alpha",
                                           since="2099-01-01"), [])

    def test_update_by_id_keeps_history(self):
        rec = self.store.save("Version un", tags=["t1"], kind="decision", importance=5,
                              pinned=True, key="k1")
        updated = self.store.update(rec["id"], content="Version deux", summary="Résumé",
                                    tags=["t2"], kind="convention", importance=3,
                                    project="/projets/alpha")
        self.assertEqual(updated["id"], rec["id"])
        self.assertEqual(updated["content"], "Version deux")
        self.assertEqual(updated["summary"], "Résumé")
        self.assertEqual(updated["tags"], ["t1", "t2"])
        self.assertEqual(updated["kind"], "convention")
        self.assertEqual(updated["importance"], 3)
        self.assertTrue(updated["pinned"])
        self.assertEqual(updated["history_count"], 1)
        self.assertEqual(updated["created_at"], rec["created_at"])
        hist = self.store.history(rec["ref"], project="/projets/alpha")
        self.assertEqual(len(hist["versions"]), 1)
        self.assertEqual(hist["versions"][0]["content"], "Version un")
        self.assertEqual(hist["versions"][0]["kind"], "decision")
        # Mise à jour sans contenu : conserve le texte courant.
        same_text = self.store.update(rec["id"], pinned=False, project="/projets/alpha")
        self.assertEqual(same_text["content"], "Version deux")
        self.assertFalse(same_text["pinned"])
        self.assertEqual(same_text["history_count"], 2)
        with self.assertRaises(ValueError):
            self.store.update(rec["id"], content="", project="/projets/alpha")
        with self.assertRaises(ValueError):
            self.store.update(rec["id"], kind="invalide", project="/projets/alpha")
        self.assertIsNone(self.store.update(rec["id"], content="x", project="/projets/beta"))
        self.assertIsNone(self.store.history(9999, project="/projets/alpha"))

    def test_related_by_tags_key_and_hops(self):
        a = self.store.save("Fait A", tags=["alpha", "shared"])
        b = self.store.save("Fait B", tags=["shared", "beta"])
        c = self.store.save("Fait C", tags=["beta", "gamma"])
        d = self.store.save("Fait D", tags=["delta"])
        keyed = self.store.save("Fait clé", key="service:pay")
        self.store.save("Fait expiré", tags=["alpha", "shared"], ttl_days=1)
        one = self.store.related("alpha", hops=1, project="/projets/alpha")
        ids_one = {r["id"]: r["hop"] for r in one}
        self.assertEqual(ids_one.get(a["id"]), 0)
        self.assertEqual(ids_one.get(b["id"]), 1)
        self.assertNotIn(c["id"], ids_one)
        self.assertNotIn(d["id"], ids_one)
        two = self.store.related("alpha", hops=2, project="/projets/alpha")
        ids_two = {r["id"]: r["hop"] for r in two}
        self.assertEqual(ids_two.get(c["id"]), 2)
        self.assertNotIn(d["id"], ids_two)
        by_key = self.store.related("service:pay", hops=1, project="/projets/alpha")
        self.assertEqual([r["id"] for r in by_key], [keyed["id"]])
        with self.assertRaises(ValueError):
            self.store.related("  ", project="/projets/alpha")
        with self.assertRaises(ValueError):
            self.store.related("x" * 100)
        clamped = self.store.related("alpha", hops=99, limit=1, project="/projets/alpha")
        self.assertEqual(len(clamped), 1)

    def test_new_kinds_are_accepted(self):
        for kind in ("spec", "playbook", "precedent", "preference", "handoff"):
            rec = self.store.save(f"Fait {kind}", kind=kind)
            self.assertEqual(rec["kind"], kind)


def _json(result):
    if isinstance(result, dict):
        return result
    if isinstance(result, tuple):
        result = result[0]
    if not isinstance(result, list):
        result = [result]
    return json.loads(getattr(result[0], "text", str(result[0])))


class MCPToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        import mcp_server
        self.server = mcp_server.build_server(str(Path(self.tmp.name) / "memo.db"),
                                              default_project="/projets/alpha")

    def call(self, name, **args):
        async def run():
            result = await self.server.call_tool(name, args)
            return _json(result)
        return asyncio.run(run())

    def test_new_tools_are_listed(self):
        async def names():
            return {t.name for t in await self.server.list_tools()}
        found = asyncio.run(names())
        for name in ("memory_update", "memory_history", "memory_related", "memory_stage"):
            self.assertIn(name, found)

    def test_mcp_roundtrip_update_history_stage_related(self):
        saved = self.call("memory_save", content="Fait initial", kind="decision",
                          key="decision:demo", pinned=True, true_since="2026-01-01")
        self.assertTrue(saved["ok"])
        ref = saved["ref"]
        self.assertTrue(saved["pinned"])
        self.assertEqual(saved["key"], "decision:demo")
        updated = self.call("memory_update", entry_id=ref, content="Fait corrigé",
                            summary="Correction", kind="convention")
        self.assertTrue(updated["ok"])
        self.assertEqual(updated["ref"], ref)
        self.assertEqual(updated["content"], "Fait corrigé")
        self.assertEqual(updated["history_count"], 1)
        hist = self.call("memory_history", entry_id=ref)
        self.assertTrue(hist["found"])
        self.assertEqual(hist["versions"][0]["content"], "Fait initial")
        staged = self.call("memory_stage", facts=[
            {"text": "Fait lot un", "kind": "note", "tags": ["lot", "shared"]},
            {"content": "Fait lot deux", "kind": "test", "tags": ["lot", "autre"], "key": "test:lot"},
            {"text": ""},
        ])
        self.assertEqual(staged["saved"], 2)
        self.assertEqual(staged["results"][2]["ok"], False)
        related = self.call("memory_related", entity="shared", hops=2, limit=10)
        self.assertGreaterEqual(related["count"], 1)
        search = self.call("memory_search", query="corrigé", as_of="2099-01-01")
        self.assertEqual(search["results"][0]["ref"], ref)
        self.call("memory_save", content="Fait global", scope="global")
        self.assertFalse(self.call("memory_save", content="Fait global 2", scope="global")["ok"])

    def test_mcp_update_and_history_reject_out_of_scope(self):
        saved = self.call("memory_save", content="Autre projet", project="/projets/beta")
        # Le serveur est verrouillé sur /projets/alpha : on ne peut pas créer dans beta.
        self.assertFalse(saved["ok"])
        created = self.call("memory_save", content="Fait alpha")
        self.assertTrue(created["ok"])
        wrong_project = self.call("memory_update", entry_id=created["ref"], project="/projets/beta")
        self.assertFalse(wrong_project["ok"])
        self.assertIn("périmètre", wrong_project["error"])
        self.assertFalse(self.call("memory_history", entry_id="M-999999")["found"])
        missing = self.call("memory_update", entry_id="M-999999", content="x")
        self.assertFalse(missing["ok"])
        self.assertIn("introuvable", missing["error"])


if __name__ == "__main__":
    unittest.main()
