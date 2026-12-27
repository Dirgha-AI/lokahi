# -*- coding: utf-8 -*-
"""Relationship-based authorization (tuple graph / userset algebra) tests.

Covers ``lokahi_relations`` (direct, computed userset, tuple-to-userset,
union/intersection/exclusion, userset subjects, nested groups, cycles,
contextual tuples, list_objects, expand) and the config-gated AuthZEN
wiring in ``lokahi_authzen.evaluate`` / ``lokahi_http``.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_authzen as authzen  # noqa: E402
import lokahi_relations as rel  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import ThreadingHTTPServer, make_handler  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"relations-test-manifest-key-00000"
TOKEN = "relations-test-bearer"


def _store(*tuples) -> rel.MemoryTupleStore:
    return rel.MemoryTupleStore(list(tuples))


def _walk(node, out=None):
    out = [] if out is None else out
    if isinstance(node, dict):
        out.append(node)
        for value in node.values():
            _walk(value, out)
    elif isinstance(node, list):
        for value in node:
            _walk(value, out)
    return out


class TestTupleStore(unittest.TestCase):
    def test_parse_string_dict_and_sequence_forms(self):
        self.assertEqual(
            rel.parse_tuple("document:doc1#viewer@user:alice"),
            rel.Tuple("document:doc1", "viewer", "user:alice"),
        )
        self.assertEqual(
            rel.parse_tuple({"object": "document:doc1", "relation": "viewer", "user": "user:alice"}),
            rel.Tuple("document:doc1", "viewer", "user:alice"),
        )
        self.assertEqual(
            rel.parse_tuple({"object": "folder:f1", "relation": "viewer",
                             "subject": {"type": "group", "id": "eng", "relation": "member"}}),
            rel.Tuple("folder:f1", "viewer", "group:eng#member"),
        )
        self.assertEqual(
            rel.parse_tuple(("document:doc1", "viewer", "group:eng#member")),
            rel.Tuple("document:doc1", "viewer", "group:eng#member"),
        )
        userset = rel.parse_tuple("document:doc1#viewer@group:eng#member")
        self.assertTrue(userset.is_userset_subject)
        self.assertEqual(userset.subject_object, "group:eng")
        self.assertEqual(userset.subject_relation, "member")
        self.assertEqual(str(userset), "document:doc1#viewer@group:eng#member")

    def test_malformed_tuples_are_rejected(self):
        for bad in ("document:doc1#viewer", "document:doc1#viewer@", "#viewer@user:alice",
                    {"object": "document:doc1", "relation": "viewer"},
                    ("document:doc1", "viewer"), 42):
            with self.subTest(bad=bad):
                with self.assertRaises(rel.RelationError):
                    rel.parse_tuple(bad)

    def test_write_read_delete_and_dedup(self):
        store = _store("document:doc1#viewer@user:alice", "document:doc1#viewer@user:alice")
        store.write("document:doc2#viewer@user:alice")
        store.write(rel.Tuple("document:doc1", "owner", "user:bob"))
        self.assertEqual(len(store), 3)  # duplicate write is a no-op
        self.assertEqual(
            {str(t) for t in store.read(object="document:doc1", relation="viewer")},
            {"document:doc1#viewer@user:alice"},
        )
        self.assertIn("document:doc2#viewer@user:alice", store)
        store.delete("document:doc1#viewer@user:alice")
        self.assertEqual(len(store), 2)
        self.assertEqual(store.objects_of_type("document"), ["document:doc1", "document:doc2"])


class TestModel(unittest.TestCase):
    def test_default_model_shape(self):
        model = rel.default_model()
        self.assertEqual(model.relation_rewrite("document", "parent"), {"this": {}})
        viewer = model.relation_rewrite("document", "viewer")
        self.assertEqual(viewer["union"][0], {"this": {}})
        self.assertIn({"computed_userset": "editor"}, viewer["union"])

    def test_dict_and_list_and_string_forms_normalise(self):
        model = rel.AuthorizationModel.from_dict({
            "types": [
                {"name": "document", "relations": {
                    "owner": "this",
                    "editor": {"union": ["this", "owner"]},
                    "viewer": {"union": [{"this": {}}, {"computed_userset": "editor"},
                                          "parent.viewer"]},
                    "parent": {"this": {}},
                }},
                {"name": "folder", "relations": {"viewer": "this"}},
            ]
        })
        self.assertEqual(model.relation_rewrite("document", "editor"),
                         {"union": [{"this": {}}, {"computed_userset": "owner"}]})
        self.assertIn(
            {"tuple_to_userset": {"tupleset": "parent", "computed_userset": "viewer"}},
            model.relation_rewrite("document", "viewer")["union"],
        )
        # Round-trips back to the canonical JSON shape.
        self.assertEqual(
            rel.AuthorizationModel.from_dict(model.to_dict()).to_dict(), model.to_dict()
        )

    def test_invalid_references_are_rejected_at_load(self):
        with self.assertRaises(rel.RelationModelError):
            rel.AuthorizationModel.from_dict({"types": {"document": {"relations": {
                "viewer": {"computed_userset": "missing"}}}}})
        with self.assertRaises(rel.RelationModelError):
            rel.AuthorizationModel.from_dict({"types": {"document": {"relations": {
                "viewer": {"tuple_to_userset": {"tupleset": "parent",
                                                 "computed_userset": "viewer"}}}}}})


class TestCheck(unittest.TestCase):
    def setUp(self):
        self.model = rel.default_model()

    def test_direct_relation(self):
        store = _store("document:doc1#viewer@user:alice")
        self.assertTrue(rel.check(self.model, store, "user:alice", "viewer", "document:doc1"))
        self.assertFalse(rel.check(self.model, store, "user:eve", "viewer", "document:doc1"))
        self.assertFalse(rel.check(self.model, store, "user:alice", "viewer", "document:doc2"))
        # Plain iterables of tuples/dicts are accepted as well as stores.
        self.assertTrue(rel.check(
            self.model, [{"object": "document:doc1", "relation": "viewer", "subject": "user:alice"}],
            "user:alice", "viewer", "document:doc1",
        ))

    def test_computed_userset(self):
        # owner -> editor (computed) -> viewer (computed)
        store = _store("document:doc1#owner@user:bob")
        self.assertTrue(rel.check(self.model, store, "user:bob", "editor", "document:doc1"))
        self.assertTrue(rel.check(self.model, store, "user:bob", "viewer", "document:doc1"))
        self.assertFalse(rel.check(self.model, store, "user:bob", "owner", "document:doc2"))

    def test_tuple_to_userset(self):
        # viewer follows doc#parent -> folder#viewer
        store = _store(
            "document:doc1#parent@folder:f1",
            "folder:f1#viewer@user:carol",
        )
        self.assertTrue(rel.check(self.model, store, "user:carol", "viewer", "document:doc1"))
        self.assertFalse(rel.check(self.model, store, "user:carol", "viewer", "document:doc2"))
        self.assertFalse(rel.check(self.model, store, "user:eve", "viewer", "document:doc1"))

    def test_userset_subject_and_nested_groups(self):
        store = _store(
            "document:doc1#viewer@group:eng#member",
            "group:eng#member@user:carol",
            "group:eng#member@group:all#member",
            "group:all#member@user:dave",
        )
        self.assertTrue(rel.check(self.model, store, "user:carol", "viewer", "document:doc1"))
        self.assertTrue(rel.check(self.model, store, "user:dave", "viewer", "document:doc1"))
        self.assertFalse(rel.check(self.model, store, "user:eve", "viewer", "document:doc1"))

    def test_union_intersection_exclusion(self):
        model = rel.AuthorizationModel.from_dict({"types": {
            "user": {},
            "document": {"relations": {
                "owner": {"this": {}},
                "banned": {"this": {}},
                "active": {"this": {}},
                "editor": {"union": [{"this": {}}, {"computed_userset": "owner"}]},
                # viewer = (this | editor) minus banned
                "viewer": {"exclusion": {
                    "base": {"union": [{"this": {}}, {"computed_userset": "editor"}]},
                    "subtract": {"computed_userset": "banned"},
                }},
                # may_read = viewer AND active
                "may_read": {"intersection": [
                    {"computed_userset": "viewer"},
                    {"computed_userset": "active"},
                ]},
            }},
        }})
        store = _store(
            "document:doc1#viewer@user:alice",
            "document:doc1#banned@user:alice",
            "document:doc1#active@user:alice",
            "document:doc1#owner@user:bob",
            "document:doc1#active@user:bob",
            "document:doc1#viewer@user:carol",
        )
        # Exclusion: alice is a direct viewer but banned.
        self.assertFalse(rel.check(model, store, "user:alice", "viewer", "document:doc1"))
        # Union+computed: bob is owner -> editor -> viewer, not banned.
        self.assertTrue(rel.check(model, store, "user:bob", "viewer", "document:doc1"))
        # Intersection: bob is viewer+active; carol is viewer only.
        self.assertTrue(rel.check(model, store, "user:bob", "may_read", "document:doc1"))
        self.assertFalse(rel.check(model, store, "user:carol", "may_read", "document:doc1"))
        self.assertFalse(rel.check(model, store, "user:alice", "may_read", "document:doc1"))

    def test_cycle_safety(self):
        # Cyclic group membership must terminate (False for outsiders,
        # True for a real member reached before the cycle closes).
        store = _store(
            "group:a#member@group:b#member",
            "group:b#member@group:a#member",
            "group:b#member@user:carol",
            "document:doc1#viewer@group:a#member",
        )
        self.assertTrue(rel.check(self.model, store, "user:carol", "viewer", "document:doc1"))
        self.assertFalse(rel.check(self.model, store, "user:eve", "viewer", "document:doc1"))

        # A self-referential computed userset is cycle-safe too.
        cyclic = rel.AuthorizationModel.from_dict({"types": {"document": {"relations": {
            "viewer": {"union": [{"this": {}}, {"computed_userset": "viewer"}]},
        }}}})
        store2 = _store("document:doc1#viewer@user:alice")
        self.assertTrue(rel.check(cyclic, store2, "user:alice", "viewer", "document:doc1"))
        self.assertFalse(rel.check(cyclic, store2, "user:eve", "viewer", "document:doc1"))

    def test_depth_bound_fails_closed(self):
        tuples = ["document:doc1#viewer@group:g0#member"]
        for index in range(10):
            tuples.append(f"group:g{index}#member@group:g{index + 1}#member")
        tuples.append("group:g10#member@user:alice")
        store = _store(*tuples)
        self.assertTrue(rel.check(self.model, store, "user:alice", "viewer", "document:doc1"))
        self.assertFalse(
            rel.check(self.model, store, "user:alice", "viewer", "document:doc1", max_depth=3)
        )
        tree = rel.expand(self.model, store, "document:doc1", "viewer", max_depth=2)
        self.assertTrue(any(n.get("type") == "depth_exceeded" for n in _walk(tree)))

    def test_contextual_tuples_are_request_only(self):
        store = _store("document:doc1#viewer@user:alice")
        self.assertFalse(rel.check(self.model, store, "user:eve", "viewer", "document:doc1"))
        self.assertTrue(rel.check(
            self.model, store, "user:eve", "viewer", "document:doc1",
            contextual_tuples=["document:doc1#viewer@user:eve"],
        ))
        # The store is untouched and the grant does not persist.
        self.assertEqual(len(store), 1)
        self.assertFalse(rel.check(self.model, store, "user:eve", "viewer", "document:doc1"))


class TestListObjectsAndExpand(unittest.TestCase):
    def setUp(self):
        self.model = rel.default_model()
        self.store = _store(
            "document:doc1#viewer@user:alice",
            "document:doc2#owner@user:alice",
            "document:doc3#viewer@user:bob",
            "document:doc3#parent@folder:f1",
            "folder:f1#viewer@user:alice",
            "folder:f2#viewer@user:alice",
        )

    def test_list_objects(self):
        # doc3 reaches alice through its parent folder (tuple-to-userset).
        self.assertEqual(
            rel.list_objects(self.model, self.store, "user:alice", "viewer", "document"),
            ["document:doc1", "document:doc2", "document:doc3"],
        )
        self.assertEqual(
            rel.list_objects(self.model, self.store, "user:alice", "viewer", "folder"),
            ["folder:f1", "folder:f2"],
        )
        self.assertEqual(
            rel.list_objects(self.model, self.store, "user:bob", "viewer", "document"),
            ["document:doc3"],
        )
        # Forward/reverse agreement: every listed object really checks,
        # and every stored document that checks is listed.
        for user in ("user:alice", "user:bob", "user:eve"):
            listed = rel.list_objects(self.model, self.store, user, "viewer", "document")
            for obj in ("document:doc1", "document:doc2", "document:doc3"):
                self.assertEqual(obj in listed, rel.check(self.model, self.store, user, "viewer", obj))

    def test_list_objects_with_contextual_tuples(self):
        self.assertEqual(
            rel.list_objects(
                self.model, self.store, "user:eve", "viewer", "document",
                contextual_tuples=["document:doc9#viewer@user:eve"],
            ),
            ["document:doc9"],
        )

    def test_expand_tree(self):
        store = _store(
            "document:doc1#viewer@user:alice",
            "document:doc1#owner@user:bob",
            "document:doc1#parent@folder:f1",
            "folder:f1#viewer@group:eng#member",
            "group:eng#member@user:carol",
        )
        tree = rel.expand(self.model, store, "document:doc1", "viewer")
        self.assertEqual(tree["object"], "document:doc1")
        self.assertEqual(tree["relation"], "viewer")
        self.assertEqual(tree["type"], "union")
        kinds = {node.get("type") for node in _walk(tree)}
        self.assertIn("computed_userset", kinds)
        self.assertIn("tuple_to_userset", kinds)
        self.assertIn("direct", kinds)
        self.assertEqual(
            rel.flatten_expand(tree), ["user:alice", "user:bob", "user:carol"]
        )
        # The tuple-to-userset branch names the parent tuple it followed.
        ttu = [n for n in _walk(tree) if n.get("type") == "tuple_to_userset"][0]
        self.assertEqual(ttu["tupleset"], "parent")
        self.assertEqual(ttu["children"][0]["object"], "folder:f1")

    def test_expand_cycle_is_marked_not_recursive(self):
        store = _store(
            "group:a#member@group:b#member",
            "group:b#member@group:a#member",
            "document:doc1#viewer@group:a#member",
        )
        tree = rel.expand(self.model, store, "document:doc1", "viewer")
        self.assertTrue(any(n.get("type") == "cycle" for n in _walk(tree)))

    def test_list_users(self):
        store = _store(
            "document:doc1#viewer@user:alice",
            "document:doc1#viewer@group:eng#member",
            "group:eng#member@user:carol",
        )
        self.assertEqual(
            rel.list_users(self.model, store, "document:doc1", "viewer"),
            ["user:alice", "user:carol"],
        )


# ---------------------------------------------------------------------------
# AuthZEN wiring
# ---------------------------------------------------------------------------

def _manifest() -> Manifest:
    manifest = Manifest(
        node="relations-node",
        informational=["meter_id"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="relations-steward",
        tools={
            "read_meter": {
                "class": "read",
                "stores_in": ["IN-DL"],
                "args": {"meter_id": "meter_id"},
            },
        },
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return manifest


def _gateway() -> LokahiMCPGateway:
    return LokahiMCPGateway(
        _manifest(), Signer(KEY), approvers={}, approval_store=ApprovalStore()
    )


def _payload(*, subject_id="alice", tool="read_meter", resource_id="doc1", context=None):
    payload = {
        "subject": {"type": "user", "id": subject_id},
        "action": {"name": tool, "properties": {"meter_id": "M-1"} if tool == "read_meter" else {}},
        "resource": {"type": "document", "id": resource_id},
        "context": {"relation": "viewer"},
    }
    if context is not None:
        payload["context"] = context
    return payload


def _relation_config(**overrides):
    config = {
        "enabled": True,
        "model": rel.default_model(),
        "tuples": _store("document:doc1#viewer@user:alice"),
        "relation": "viewer",
    }
    config.update(overrides)
    return authzen.RelationConfig(**config)


class TestAuthZENRelationsUnit(unittest.TestCase):
    def test_disabled_by_default_behaves_as_before(self):
        gateway = _gateway()
        request = authzen.parse_request(_payload())
        result = authzen.evaluate(gateway, request)  # no relations config at all
        body = authzen.decision_response(result, request)
        self.assertTrue(body["decision"])
        self.assertNotIn("relations", body["context"])

        disabled = _relation_config(enabled=False)
        result = authzen.evaluate(gateway, request, relations=disabled)
        body = authzen.decision_response(result, request)
        self.assertTrue(body["decision"])
        self.assertNotIn("relations", body["context"])

    def test_enabled_pass_still_needs_gateway_allow(self):
        gateway = _gateway()
        request = authzen.parse_request(_payload())
        result = authzen.evaluate(gateway, request, relations=_relation_config())
        body = authzen.decision_response(result, request)
        self.assertTrue(body["decision"])
        relations = body["context"]["relations"]
        self.assertTrue(relations["allowed"])
        self.assertEqual(relations["matched_user"], "user:alice")
        self.assertEqual(relations["matched_object"], "document:doc1")
        self.assertEqual(relations["expand"]["object"], "document:doc1")
        self.assertIn("relation_allowed:viewer:document:doc1", body["context"]["reasons"])

    def test_enabled_deny_fails_closed_without_touching_gateway(self):
        gateway = _gateway()
        request = authzen.parse_request(_payload(subject_id="eve"))
        ledger_before = len(gateway.ledger.entries)
        result = authzen.evaluate(gateway, request, relations=_relation_config())
        body = authzen.decision_response(result, request)
        self.assertFalse(body["decision"])
        self.assertEqual(body["context"]["outcome"], "FORBIDDEN")
        self.assertTrue(any(r.startswith("relation_denied:viewer:") for r in body["context"]["reasons"]))
        self.assertFalse(body["context"]["relations"]["allowed"])
        # The denial never reached the gateway: no ledger entry was written.
        self.assertEqual(len(gateway.ledger.entries), ledger_before)

    def test_gateway_deny_wins_over_relation_pass(self):
        gateway = _gateway()
        # read_meter is in the manifest; an unknown tool is refused there,
        # even though alice's relation to the document passes.
        request = authzen.parse_request(_payload(tool="not_in_manifest"))
        result = authzen.evaluate(gateway, request, relations=_relation_config())
        body = authzen.decision_response(result, request)
        self.assertFalse(body["decision"])
        self.assertTrue(body["context"]["relations"]["allowed"])
        self.assertIn("tool_not_in_manifest:not_in_manifest", body["context"]["reasons"])

    def test_contextual_tuples_in_authzen_context(self):
        gateway = _gateway()
        store = _store("document:doc1#viewer@user:alice")
        config = _relation_config(tuples=store)
        request = authzen.parse_request(_payload(
            subject_id="eve",
            context={
                "relation": "viewer",
                "relation_tuples": ["document:doc1#viewer@user:eve"],
            },
        ))
        result = authzen.evaluate(gateway, request, relations=config)
        body = authzen.decision_response(result, request)
        self.assertTrue(body["decision"])
        self.assertEqual(body["context"]["relations"]["contextual_tuple_count"], 1)
        # Ephemeral: not persisted to the store, and the next request
        # without the context is denied again.
        self.assertEqual(len(store), 1)
        follow_up = authzen.parse_request(_payload(subject_id="eve"))
        result = authzen.evaluate(gateway, follow_up, relations=config)
        self.assertFalse(authzen.decision_response(result, follow_up)["decision"])

    def test_enabled_without_model_and_malformed_context_fail_closed(self):
        gateway = _gateway()
        request = authzen.parse_request(_payload())
        result = authzen.evaluate(
            gateway, request,
            relations=authzen.RelationConfig(enabled=True, model=None, tuples=[]),
        )
        body = authzen.decision_response(result, request)
        self.assertFalse(body["decision"])
        self.assertIn("relation_model_not_configured", body["context"]["reasons"])

        bad = authzen.parse_request(_payload(context={
            "relation": "viewer", "relation_tuples": ["not-a-tuple"],
        }))
        result = authzen.evaluate(gateway, bad, relations=_relation_config())
        body = authzen.decision_response(result, bad)
        self.assertFalse(body["decision"])
        self.assertTrue(any(
            r.startswith("relation_context_invalid:") for r in body["context"]["reasons"]
        ))

    def test_decision_response_forces_false_on_denied_evidence(self):
        gateway = _gateway()
        request = authzen.parse_request(_payload())
        result = authzen.evaluate(gateway, request)
        self.assertTrue(authzen.decision_response(result, request)["decision"])
        denied = authzen.decision_response(
            result, request,
            relations_evidence={"enabled": True, "applicable": True, "allowed": False,
                                "reason": "relation_denied:viewer:document:doc1"},
        )
        self.assertFalse(denied["decision"])


class TestAuthZENRelationsHTTP(unittest.TestCase):
    def setUp(self):
        self.port = self._free_port()
        self.gateway = _gateway()
        handler = make_handler(
            self.gateway, bearer_tokens=[TOKEN],
            principal_binding="pep",
            authzen_relations=_relation_config(),
        )
        self.assertTrue(handler.authzen_relations_active)
        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        time.sleep(0.05)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    @staticmethod
    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def _post(self, payload):
        url = f"http://127.0.0.1:{self.port}{authzen.AUTHZEN_PATH}"
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"},
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_http_relation_pass_and_deny(self):
        status, body = self._post(_payload())
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])
        self.assertTrue(body["context"]["relations"]["allowed"])

        status, body = self._post(_payload(subject_id="eve"))
        self.assertEqual(status, 200)
        self.assertFalse(body["decision"])
        self.assertEqual(body["context"]["outcome"], "FORBIDDEN")
        self.assertFalse(body["context"]["relations"]["allowed"])

    def test_http_contextual_tuple_grant_is_ephemeral(self):
        status, body = self._post(_payload(
            subject_id="eve",
            context={"relation_tuples": [{"object": "document:doc1", "relation": "viewer",
                                           "subject": "user:eve"}]},
        ))
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])
        status, body = self._post(_payload(subject_id="eve"))
        self.assertFalse(body["decision"])

    def test_enabled_without_model_refuses_construction(self):
        with self.assertRaises(Exception) as caught:
            make_handler(
                _gateway(), bearer_tokens=[TOKEN],
                principal_binding="pep",
                authzen_relations=authzen.RelationConfig(enabled=True, model=None),
            )
        self.assertIn("authzen_relations", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
