# -*- coding: utf-8 -*-
"""Declarative policy schema validation (Cedar validation-triad gap, item 1).

Covers ``tools/lokahi_schema.py``: a valid policy passes; unknown entity
types and attributes are errors in strict mode; wrong literal types
against an attribute's declared type are errors; an optional attribute
used unguarded (negated / ``!=``) is a missing-required-attribute error;
permissive mode and schema-undeclared namespaces degrade to warnings;
DAK pack validation (structural, tool classes, pack attributes); the
CLI exit codes; and the config-gated Admin API PUT refusal (422 with
findings, old revision kept, no-schema behaviour unchanged).

Run: python -m pytest tests/test_schema.py -q
"""
import copy
import json
import subprocess
import sys
import tempfile
import threading
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

import lokahi_schema  # noqa: E402
from lokahi_http import HttpTransportError, build_server, make_handler  # noqa: E402
from lokahi_policy_frontends import parse_cedar_to_ir  # noqa: E402
from lokahi_policy_repository import MemoryDriver  # noqa: E402

SCHEMA = {
    "format": "lokahi-policy-schema/1",
    "entity_types": {
        "User": {"attributes": {
            "department": {"type": "string", "required": True},
            "clearance_level": {"type": "number", "required": True},
            "groups": {"type": "list", "item_type": "string"},
        }},
        "Meter": {"attributes": {
            "region": {"type": "string", "required": True},
            "active": {"type": "bool", "required": True},
        }},
    },
    "namespaces": {
        "context": {"attributes": {
            "meter_id": {"type": "string", "required": True},
            "emergency": {"type": "bool"},
            "clearance": {"type": "string"},
            "threshold": {"type": "number"},
            "tags": {"type": "list", "item_type": "string"},
            "profile": {"type": "record", "fields": {
                "region": {"type": "string", "required": True},
                "note": {"type": "string"},
            }},
        }},
    },
    "tool_classes": ["read", "write_reversible", "write_irreversible",
                     "money", "egress", "code_exec"],
    "pack_attributes": {
        "owner_team": {"type": "string", "required": True},
        "money_cap_minor": {"type": "number"},
    },
}

VALID_PACK = {
    "pack_id": "schema-test-pack",
    "version": "1",
    "owner_team": "ops",
    "tool_class_map": {"read_meter": "read", "cut_valve": "write_irreversible"},
    "deny_tools": ["cut_valve"],
    "money_cap_minor": 1000,
}


def cond(operand, operator="==", value=None, negated=False, **kw):
    doc = {"operand": operand, "operator": operator, "value": value,
           "negated": negated}
    doc.update(kw)
    return doc


def ir_with(conditions, principal=None, resource=None):
    return {
        "format": "lokahi-rule-ir/1",
        "source_format": "cedar",
        "profile": "robot",
        "default": "REFUSE",
        "fail_closed": False,
        "rules": [{
            "id": "cedar:0", "kind": "permit",
            "effect": "ALLOW", "verdict": "ALLOW",
            "principal": principal or {"operator": "any", "value": None},
            "action": {"operator": "==", "value": "Action::read_meter"},
            "resource": resource or {"operator": "any", "value": None},
            "conditions": conditions,
            "source_format": "cedar", "index": 0,
        }],
        "errors": [],
        "summary": {"ALLOW": 1, "REFUSE": 0, "errors": 0},
    }


def valid_ir(meter_id="M-104"):
    return ir_with(
        [
            cond("context.meter_id", "==", meter_id),
            cond("principal.department", "==", "engineering"),
            cond("resource.region", "==", "eu-west"),
            cond("context.profile.region", "==", "eu"),
            cond("context.tags", "contains", "urgent"),
            cond("context.clearance", "==", "approved"),
        ],
        principal={"operator": "==", "value": "User::alice"},
        resource={"operator": "==", "value": "Meter::M-104"},
    )


def codes(findings):
    return [f.code for f in findings]


def error_codes(findings):
    return [f.code for f in findings if f.severity == "error"]


# ----------------------------------------------------------------------
# Valid policies
# ----------------------------------------------------------------------

def test_valid_handwritten_ir_passes():
    assert lokahi_schema.validate_policy(valid_ir(), SCHEMA) == []


def test_valid_cedar_compiled_ir_passes():
    ir = parse_cedar_to_ir(
        'permit(principal, action == Action::"read_meter", resource)'
        ' when { context.meter_id == "M-104" };')
    assert ir["errors"] == []
    assert lokahi_schema.validate_policy(ir, SCHEMA) == []


def test_valid_operator_forms_pass():
    ir = ir_with([
        cond("context.clearance", "in", ["approved", "supervisor"]),
        cond("context.threshold", ">=", 5),
        cond("context.meter_id", "in", ["M-104"]),
        cond("context.tags", "==", ["a", "b"]),
        cond("context.emergency", "==", True),
    ])
    assert lokahi_schema.validate_policy(ir, SCHEMA) == []


def test_schema_document_itself_is_valid():
    assert lokahi_schema.validate_schema(SCHEMA) == []


# ----------------------------------------------------------------------
# Unknown entity types / attributes
# ----------------------------------------------------------------------

def test_unknown_context_attribute_is_an_error():
    ir = ir_with([cond("context.bogus", "==", "x")])
    findings = lokahi_schema.validate_policy(ir, SCHEMA)
    assert codes(findings) == ["unknown_attribute"]
    assert findings[0].severity == "error"
    assert findings[0].namespace == "context"
    assert findings[0].attribute == "bogus"


def test_unknown_attribute_on_pinned_entity_type_is_an_error():
    ir = ir_with(
        [cond("principal.bogus", "==", "x")],
        principal={"operator": "==", "value": "User::alice"})
    findings = lokahi_schema.validate_policy(ir, SCHEMA)
    assert "unknown_attribute" in error_codes(findings)
    assert any(f.entity_type == "User" for f in findings)


def test_unknown_entity_type_is_an_error():
    ir = ir_with(
        [cond("principal.department", "==", "eng")],
        principal={"operator": "==", "value": "Wizard::gandalf"})
    findings = lokahi_schema.validate_policy(ir, SCHEMA)
    assert codes(findings) == ["unknown_entity_type"]
    assert findings[0].entity_type == "Wizard"


def test_unknown_resource_entity_type_is_an_error():
    ir = ir_with([], resource={"operator": "==", "value": "Gadget::g-1"})
    findings = lokahi_schema.validate_policy(ir, SCHEMA)
    assert codes(findings) == ["unknown_entity_type"]


# ----------------------------------------------------------------------
# Wrong literal types
# ----------------------------------------------------------------------

@pytest.mark.parametrize("condition", [
    cond("context.meter_id", "==", 42),
    cond("context.threshold", "==", True),          # bool is not number
    cond("context.emergency", "==", 1),             # int is not bool
    cond("context.emergency", "==", "yes"),
    cond("context.threshold", "<", "high"),
    cond("context.meter_id", "contains", "M"),      # contains on a string
    cond("context.clearance", "in", "approved"),    # in needs a list
    cond("context.tags", "==", [1, 2]),             # list item type
    cond("context.tags", "contains", 7),            # item type via contains
    cond("principal.clearance_level", "==", "high",
         ),  # pinned below via any-scope union resolution
])
def test_wrong_literal_type_is_an_error(condition):
    ir = ir_with(
        [condition],
        principal={"operator": "==", "value": "User::alice"})
    findings = lokahi_schema.validate_policy(ir, SCHEMA)
    assert "attribute_type_mismatch" in error_codes(findings), findings


def test_dereferencing_a_non_record_is_a_type_mismatch():
    ir = ir_with([cond("context.meter_id.foo", "==", "x")])
    findings = lokahi_schema.validate_policy(ir, SCHEMA)
    assert "attribute_type_mismatch" in error_codes(findings)


def test_record_subfield_checks():
    ok = ir_with([cond("context.profile.region", "==", "eu")])
    assert lokahi_schema.validate_policy(ok, SCHEMA) == []

    unknown_field = ir_with([cond("context.profile.bogus", "==", "eu")])
    findings = lokahi_schema.validate_policy(unknown_field, SCHEMA)
    assert "unknown_attribute" in error_codes(findings)

    extra_literal_field = ir_with([cond("context.profile", "==",
                                        {"region": "eu", "bogus": 1})])
    findings = lokahi_schema.validate_policy(extra_literal_field, SCHEMA)
    assert "unknown_attribute" in error_codes(findings)

    missing_literal_field = ir_with([cond("context.profile", "==",
                                          {"note": "x"})])
    findings = lokahi_schema.validate_policy(missing_literal_field, SCHEMA)
    assert "missing_required_attribute" in error_codes(findings)


# ----------------------------------------------------------------------
# Missing required attribute (unguarded use of an optional attribute)
# ----------------------------------------------------------------------

def test_negated_use_of_optional_attribute_is_missing_required():
    ir = ir_with([cond("context.clearance", "==", "approved", negated=True)])
    findings = lokahi_schema.validate_policy(ir, SCHEMA)
    assert "missing_required_attribute" in error_codes(findings)


def test_neq_use_of_optional_attribute_is_missing_required():
    ir = ir_with([cond("context.threshold", "!=", 5)])
    findings = lokahi_schema.validate_policy(ir, SCHEMA)
    assert "missing_required_attribute" in error_codes(findings)


def test_guarded_and_positive_uses_of_optional_attributes_pass():
    guarded = ir_with([cond("context.clearance", "==", "approved",
                            negated=True, guarded=True)])
    assert lokahi_schema.validate_policy(guarded, SCHEMA) == []

    positive = ir_with([cond("context.clearance", "==", "approved")])
    assert lokahi_schema.validate_policy(positive, SCHEMA) == []

    required_negated = ir_with([cond("context.meter_id", "==", "M-1",
                                     negated=True)])
    assert lokahi_schema.validate_policy(required_negated, SCHEMA) == []


def test_unless_compiled_ir_uses_optional_unguarded():
    ir = parse_cedar_to_ir(
        'permit(principal, action == Action::"read_meter", resource)'
        ' unless { context.clearance == "approved" };')
    assert ir["errors"] == []
    findings = lokahi_schema.validate_policy(ir, SCHEMA)
    assert "missing_required_attribute" in error_codes(findings)


# ----------------------------------------------------------------------
# Warning-only cases
# ----------------------------------------------------------------------

def test_permissive_mode_downgrades_unknown_attribute_to_warning():
    ir = ir_with([cond("context.bogus", "==", "x")])
    findings = lokahi_schema.validate_policy(ir, SCHEMA, mode="permissive")
    assert findings, findings
    assert all(f.severity == "warning" for f in findings)
    assert "unknown_attribute" in codes(findings)
    assert not lokahi_schema.has_errors(findings)


def test_schema_level_permissive_mode():
    schema = copy.deepcopy(SCHEMA)
    schema["mode"] = "permissive"
    ir = ir_with([cond("context.bogus", "==", "x")])
    findings = lokahi_schema.validate_policy(ir, schema)
    assert findings and not lokahi_schema.has_errors(findings)


def test_undeclared_namespace_is_a_warning_not_an_error():
    schema = {"entity_types": copy.deepcopy(SCHEMA["entity_types"])}
    ir = ir_with([cond("context.meter_id", "==", "M-104")])
    findings = lokahi_schema.validate_policy(ir, schema)
    assert codes(findings) == ["undeclared_attribute"]
    assert findings[0].severity == "warning"


def test_open_record_subfield_is_a_warning():
    schema = copy.deepcopy(SCHEMA)
    schema["namespaces"]["context"]["attributes"]["profile"] = {
        "type": "record"}
    ir = ir_with([cond("context.profile.region", "==", "eu")])
    findings = lokahi_schema.validate_policy(ir, schema)
    assert codes(findings) == ["undeclared_attribute"]
    assert findings[0].severity == "warning"


def test_type_mismatch_stays_an_error_in_permissive_mode():
    ir = ir_with([cond("context.meter_id", "==", 42)])
    findings = lokahi_schema.validate_policy(ir, SCHEMA, mode="permissive")
    assert "attribute_type_mismatch" in error_codes(findings)


# ----------------------------------------------------------------------
# Invalid schema / malformed policy handling (fail closed, no raises)
# ----------------------------------------------------------------------

def test_invalid_schema_type_is_reported():
    bad = {"entity_types": {"User": {"attributes": {
        "department": {"type": "date"}}}}}
    findings = lokahi_schema.validate_schema(bad)
    assert "invalid_schema" in error_codes(findings)


def test_unknown_top_level_schema_key_is_reported():
    findings = lokahi_schema.validate_schema({"entty_types": {}})
    assert "invalid_schema" in error_codes(findings)


def test_policy_against_invalid_schema_fails_closed():
    bad = {"entity_types": {"User": {"attributes": {
        "department": {"type": "date"}}}}}
    findings = lokahi_schema.validate_policy(valid_ir(), bad)
    assert findings and all(f.severity == "error" for f in findings)
    assert "invalid_schema" in codes(findings)


def test_bad_mode_argument_raises():
    with pytest.raises(ValueError):
        lokahi_schema.validate_policy(valid_ir(), SCHEMA, mode="yolo")


@pytest.mark.parametrize("bad_ir", [
    "junk",
    {"rules": "nope"},
    {"nope": []},
    ir_with([{"operator": "==", "value": "x"}]),
    ir_with([cond("context.meter_id", "~=", "M-1")]),
    ir_with(["context.meter_id == M-1"]),
])
def test_malformed_ir_is_an_invalid_policy_error(bad_ir):
    findings = lokahi_schema.validate_policy(bad_ir, SCHEMA)
    assert "invalid_policy" in error_codes(findings), findings


# ----------------------------------------------------------------------
# DAK pack validation
# ----------------------------------------------------------------------

def test_valid_pack_passes():
    assert lokahi_schema.validate_pack(VALID_PACK, SCHEMA) == []
    assert lokahi_schema.validate_policy_document(VALID_PACK, SCHEMA) == []


def test_pack_tool_class_outside_schema_is_an_error():
    schema = copy.deepcopy(SCHEMA)
    schema["tool_classes"] = ["read"]
    findings = lokahi_schema.validate_pack(VALID_PACK, schema)
    assert "unknown_tool_class" in error_codes(findings)


def test_pack_missing_required_attribute_is_an_error():
    pack = {k: v for k, v in VALID_PACK.items() if k != "owner_team"}
    findings = lokahi_schema.validate_pack(pack, SCHEMA)
    assert "missing_required_attribute" in error_codes(findings)


def test_pack_attribute_wrong_type_is_an_error():
    pack = dict(VALID_PACK, owner_team=42)
    findings = lokahi_schema.validate_pack(pack, SCHEMA)
    assert "attribute_type_mismatch" in error_codes(findings)


def test_pack_structurally_invalid_is_an_error():
    pack = dict(VALID_PACK, money_cap_minor="lots")
    findings = lokahi_schema.validate_pack(pack, SCHEMA)
    assert "invalid_pack" in error_codes(findings)


def test_pack_with_embedded_ir_is_validated_as_ir():
    pack = dict(VALID_PACK)
    pack["policy_ir"] = ir_with([cond("context.bogus", "==", "x")])
    findings = lokahi_schema.validate_pack(pack, SCHEMA)
    assert "unknown_attribute" in error_codes(findings)


def test_generic_document_is_not_a_valid_pack():
    findings = lokahi_schema.validate_pack({"note": "hi"}, SCHEMA)
    assert "invalid_pack" in error_codes(findings)
    assert lokahi_schema.document_kind({"note": "hi"}) == "generic"
    assert lokahi_schema.document_kind(valid_ir()) == "ir"
    assert lokahi_schema.document_kind(VALID_PACK) == "pack"


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def _run_cli(*args):
    return subprocess.run(
        [sys.executable, str(ROOT / "tools" / "lokahi_schema.py"), *args],
        capture_output=True, text=True, cwd=str(ROOT), timeout=30)


def _write_json(path, doc):
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return str(path)


def test_cli_exit_codes(tmp_path):
    schema_path = _write_json(tmp_path / "schema.json", SCHEMA)
    good = _write_json(tmp_path / "good.json", valid_ir())
    bad = _write_json(tmp_path / "bad.json",
                      ir_with([cond("context.bogus", "==", "x")]))

    ok = _run_cli("validate", good, "--schema", schema_path)
    assert ok.returncode == 0, (ok.stdout, ok.stderr)
    assert "valid:" in ok.stdout

    denied = _run_cli("validate", bad, "--schema", schema_path)
    assert denied.returncode == 1, (denied.stdout, denied.stderr)
    assert "unknown_attribute" in denied.stdout
    assert "error unknown_attribute" in denied.stdout


def test_cli_warning_only_exits_zero(tmp_path):
    schema = copy.deepcopy(SCHEMA)
    schema["mode"] = "permissive"
    schema_path = _write_json(tmp_path / "schema.json", schema)
    bad = _write_json(tmp_path / "bad.json",
                      ir_with([cond("context.bogus", "==", "x")]))
    result = _run_cli("validate", bad, "--schema", schema_path)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "warning unknown_attribute" in result.stdout


def test_cli_json_output(tmp_path):
    schema_path = _write_json(tmp_path / "schema.json", SCHEMA)
    bad = _write_json(tmp_path / "bad.json",
                      ir_with([cond("context.bogus", "==", "x")]))
    result = _run_cli("validate", bad, "--schema", schema_path, "--json")
    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert payload["valid"] is False
    assert payload["errors"] == 1
    assert payload["findings"][0]["code"] == "unknown_attribute"
    assert payload["findings"][0]["severity"] == "error"


def test_cli_validate_pack_and_schema(tmp_path):
    schema_path = _write_json(tmp_path / "schema.json", SCHEMA)
    pack_path = _write_json(tmp_path / "pack.json", VALID_PACK)
    ok = _run_cli("validate-pack", pack_path, "--schema", schema_path)
    assert ok.returncode == 0, (ok.stdout, ok.stderr)

    schema_ok = _run_cli("validate-schema", schema_path)
    assert schema_ok.returncode == 0, (schema_ok.stdout, schema_ok.stderr)

    bad_schema_path = _write_json(tmp_path / "bad-schema.json",
                                  {"entity_types": {"User": {"attributes": {
                                      "department": {"type": "date"}}}}})
    denied = _run_cli("validate-schema", bad_schema_path)
    assert denied.returncode == 1
    assert "invalid_schema" in denied.stdout

    missing = _run_cli("validate", str(tmp_path / "missing.json"),
                       "--schema", schema_path)
    assert missing.returncode == 2


# ----------------------------------------------------------------------
# Admin API gate (config-gated PUT refusal)
# ----------------------------------------------------------------------

CONSUMER_TOKEN = "schema-admin-consumer-token"
ADMIN_TOKEN = "schema-admin-admin-token"


class SchemaAdminCase(unittest.TestCase):
    def setUp(self):
        self._servers = []

    def tearDown(self):
        for server, thread in reversed(self._servers):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)
        self._servers.clear()

    def start_server(self, repo, **kw):
        kw.setdefault("bearer_tokens", [CONSUMER_TOKEN])
        kw.setdefault("admin_enabled", True)
        kw.setdefault("admin_bearer_tokens", [ADMIN_TOKEN])
        server = build_server(types.SimpleNamespace(), "127.0.0.1", 0,
                              policy_repository=repo, **kw)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._servers.append((server, thread))
        return server, server.server_address[1]

    def request(self, port, method, path, token=ADMIN_TOKEN, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
                                     data=data, method=method)
        if token is not None:
            req.add_header("Authorization", f"Bearer {token}")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8")
            return exc.code, json.loads(payload) if payload else {}


class TestAdminSchemaGate(SchemaAdminCase):
    def test_schema_refusal_keeps_old_revision(self):
        repo = MemoryDriver({"ir.json": valid_ir()})
        server, port = self.start_server(repo, policy_schema=SCHEMA)
        self.assertTrue(server.policy_schema_active)
        self.assertEqual(repo.revision(), 1)

        bogus = ir_with([cond("context.bogus", "==", "x")])
        code, body = self.request(port, "PUT", "/admin/policies/ir.json",
                                  body=bogus)
        self.assertEqual(code, 422)
        self.assertEqual(body["error"], "invalid_policy")
        self.assertEqual(body["revision"], 1)
        finding_codes = [f["code"] for f in body["findings"]]
        self.assertIn("unknown_attribute", finding_codes)
        self.assertTrue(all(f["severity"] == "error"
                            for f in body["findings"]
                            if f["code"] == "unknown_attribute"))
        # Old revision kept: nothing mutated, stored policy untouched.
        self.assertEqual(repo.revision(), 1)
        self.assertEqual(repo.get("ir.json"), valid_ir())

        # A schema-valid update applies cleanly.
        code, body = self.request(port, "PUT", "/admin/policies/ir.json",
                                  body=valid_ir(meter_id="M-105"))
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 2)
        self.assertNotIn("schema_findings", body)

        # Generic JSON documents are not schema-checked (documented skip).
        code, body = self.request(port, "PUT", "/admin/policies/note.json",
                                  body={"note": "hi"})
        self.assertEqual(code, 201)
        self.assertEqual(repo.revision(), 3)

    def test_no_schema_means_current_behaviour(self):
        repo = MemoryDriver({"ir.json": valid_ir()})
        server, port = self.start_server(repo)
        self.assertFalse(server.policy_schema_active)

        bogus = ir_with([cond("context.bogus", "==", "x")])
        code, body = self.request(port, "PUT", "/admin/policies/ir.json",
                                  body=bogus)
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 2)

    def test_warning_only_put_applies_with_findings_attached(self):
        schema = copy.deepcopy(SCHEMA)
        schema["mode"] = "permissive"
        repo = MemoryDriver({"ir.json": valid_ir()})
        _server, port = self.start_server(repo, policy_schema=schema)

        bogus = ir_with([cond("context.bogus", "==", "x")])
        code, body = self.request(port, "PUT", "/admin/policies/ir.json",
                                  body=bogus)
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 2)
        self.assertIn("unknown_attribute",
                      [f["code"] for f in body["schema_findings"]])
        self.assertTrue(all(f["severity"] == "warning"
                            for f in body["schema_findings"]))

    def test_invalid_schema_refuses_construction_and_path_loads(self):
        gateway = types.SimpleNamespace()
        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "bad-schema.json"
            _write_json(bad_path, {"entity_types": {"User": {"attributes": {
                "department": {"type": "date"}}}}})
            with self.assertRaises(HttpTransportError):
                make_handler(gateway, policy_repository=MemoryDriver(),
                             admin_enabled=True,
                             admin_bearer_tokens=[ADMIN_TOKEN],
                             policy_schema=str(bad_path))
            with self.assertRaises(HttpTransportError):
                make_handler(gateway, policy_repository=MemoryDriver(),
                             admin_enabled=True,
                             admin_bearer_tokens=[ADMIN_TOKEN],
                             policy_schema={"nonsense": True})

            good_path = Path(tmp) / "schema.json"
            _write_json(good_path, SCHEMA)
            handler = make_handler(gateway, policy_repository=MemoryDriver(),
                                   admin_enabled=True,
                                   admin_bearer_tokens=[ADMIN_TOKEN],
                                   policy_schema=str(good_path))
            self.assertTrue(handler.policy_schema_active)
            self.assertEqual(handler.policy_schema["format"],
                             "lokahi-policy-schema/1")


if __name__ == "__main__":
    unittest.main()
