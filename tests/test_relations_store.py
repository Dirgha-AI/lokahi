# -*- coding: utf-8 -*-
"""SQLite tuple store and consistency tokens for relationship authz (G-21)."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_relations as rel  # noqa: E402


class TestSqliteTupleStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "tuples.sqlite3")
        self.store = rel.SqliteTupleStore(self.path)
        self.model = rel.default_model()

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_write_read_delete_are_ordered_deduplicated_and_persistent(self):
        self.store.write("document:doc1#viewer@user:alice")
        self.store.write("document:doc1#viewer@user:alice", "document:doc2#viewer@user:bob")
        self.assertEqual(len(self.store), 2)
        self.assertEqual([str(t) for t in self.store.read()], [
            "document:doc1#viewer@user:alice",
            "document:doc2#viewer@user:bob",
        ])
        self.assertEqual(
            [str(t) for t in self.store.read(object="document:doc1")],
            ["document:doc1#viewer@user:alice"],
        )
        self.assertIn("document:doc2#viewer@user:bob", self.store)
        self.store.delete("document:doc1#viewer@user:alice")
        self.assertEqual(len(self.store), 1)

        reopened = rel.SqliteTupleStore(self.path)
        try:
            self.assertEqual([str(t) for t in reopened.read_all()],
                             ["document:doc2#viewer@user:bob"])
        finally:
            reopened.close()

    def test_existing_checks_pass_with_the_sqlite_store(self):
        self.store.write(
            "folder:f1#viewer@user:carol",
            "document:doc1#parent@folder:f1",
            "document:doc1#viewer@user:alice",
        )
        self.assertTrue(rel.check(self.model, self.store, "user:alice", "viewer", "document:doc1"))
        self.assertTrue(rel.check(self.model, self.store, "user:carol", "viewer", "document:doc1"))
        self.assertFalse(rel.check(self.model, self.store, "user:eve", "viewer", "document:doc1"))

    def test_contextual_tuples_are_not_persisted_and_have_no_last_effect(self):
        self.store.write("document:doc1#viewer@user:alice")
        self.assertTrue(rel.check(
            self.model, self.store, "user:bob", "viewer", "document:doc1",
            contextual_tuples=["document:doc1#viewer@user:bob"],
        ))
        self.assertFalse(rel.check(self.model, self.store, "user:bob", "viewer", "document:doc1"))
        self.assertEqual(len(self.store), 1)

    def test_consistency_token_changes_only_on_mutations_and_detects_stale_reads(self):
        token0 = self.store.consistency_token()
        self.assertEqual(token0["revision"], 0)
        self.store.write("document:doc1#viewer@user:alice")
        token1 = self.store.consistency_token()
        self.assertEqual(token1["revision"], 1)
        self.assertNotEqual(token0["digest"], token1["digest"])
        self.assertTrue(self.store.is_current(token1))
        self.assertFalse(self.store.is_current(token0))

        # Idempotent write does not bump the revision.
        self.store.write("document:doc1#viewer@user:alice")
        self.assertEqual(self.store.consistency_token(), token1)

        self.store.delete("document:doc1#viewer@user:alice")
        token2 = self.store.consistency_token()
        self.assertEqual(token2["revision"], 2)
        self.assertFalse(self.store.is_current(token1))
        self.assertFalse(self.store.is_current({"revision": 2}))

    def test_malformed_filters_and_tuples_are_refused(self):
        with self.assertRaises(rel.RelationError):
            self.store.read(unknown="x")
        with self.assertRaises(rel.RelationError):
            self.store.write("not-a-tuple")


if __name__ == "__main__":
    unittest.main()
