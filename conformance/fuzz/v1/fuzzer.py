#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lokahi adversarial fuzz campaign v1 (SANC-306 / SW02).

Deterministic, seeded, mutation-based fuzzing over the parser, verifier and
gate surfaces that the SW02 brief names: gate bypass, fail-closed, parser
edges, approval digest binding, replay/forgery.

Every case is one mutated input to one target. A target passes only when the
contract holds:

* parsers (AuthZEN, batch, planner, manifest, approval) either return a
  well-formed value or raise their documented validation error -- never an
  unexpected exception;
* the Cedar and Rego frontends and ``lint_rego`` never raise on arbitrary
  text, the robot profile returns only the fail-closed REFUSE IR when there
  is any error, and evaluation is deterministic and never allows past a
  matching REFUSE rule or a malformed rule or context;
* the VLA WASM fast path never raises and never allows an input outside the
  documented chunk contract (shape, finite values, joint limits, delta
  bound, at most 100 rows);
* canonicalisers are deterministic and reject non-JSON numbers;
* verifiers (evidence, SCITT, verdict chain, ledger, policy bundle) never
  raise on tampered input and never report a mutated object as valid;
* approval acceptance never accepts a vote that does not individually verify,
  is expired, is for another digest, or reuses a nonce;
* action digests bind every semantic field and the manifest;
* the gateway never raises, never allows a tool outside the manifest, never
  allows non-JSON arguments, and never allows a malformed JSON-RPC request.

Run from the repository root::

    python conformance/fuzz/v1/fuzzer.py --cases 10000000 --workers 4
    python conformance/fuzz/v1/fuzzer.py --cases 10000 --seed 7 --json-out /tmp/fuzz.json
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import math
import multiprocessing as mp
import os
import random
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TOOLS = ROOT / "tools"
ADV = ROOT / "conformance" / "adversarial" / "v1"
for _path in (str(TOOLS), str(ADV)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import lokahi  # noqa: E402
import lokahi_authzen as authzen  # noqa: E402
import lokahi_evidence as evidence  # noqa: E402
import lokahi_planner as planner  # noqa: E402
import lokahi_policy_bundles as bundles  # noqa: E402
import lokahi_policy_frontends as policy  # noqa: E402
import lokahi_scitt as scitt  # noqa: E402
import lokahi_verdict_chain as vchain  # noqa: E402
import lokahi_xacml as xacml  # noqa: E402
import runner as adv  # noqa: E402
from lokahi import (  # noqa: E402
    Action,
    Approval,
    Ledger,
    Manifest,
    Signer,
    accept_approvals,
    canonical,
    canonical_jcs,
    compute_action_digest,
)
from mcp_stdio_proxy import _arguments_json_safe  # noqa: E402
from vla import wasm_gate as vla_wasm  # noqa: E402

SUITE_VERSION = "v1"

# Target weights: fast parsers/canonicalisers dominate; the stateful gateway
# and signature-heavy verifiers keep a meaningful but bounded share.
WEIGHTS: dict[str, int] = {
    "canonical": 14,
    "authzen": 12,
    "authzen_batch": 10,
    "planner": 10,
    "manifest": 10,
    "approval": 10,
    "accept_approvals": 6,
    "digest": 10,
    "ledger": 8,
    "xacml": 6,
    "evidence": 2,
    "scitt": 2,
    "verdict_chain": 2,
    "policy_bundle": 2,
    "policy_cedar": 8,
    "policy_rego": 8,
    "policy_eval": 8,
    "vla_wasm": 6,
    "gateway": 1,
}
TARGETS = list(WEIGHTS)

EDGE_VALUES: list[Any] = [
    None,
    True,
    False,
    0,
    -1,
    1,
    2,
    2**63,
    -(2**63),
    10**30,
    1.5,
    -0.0,
    float("nan"),
    float("inf"),
    float("-inf"),
    "",
    " ",
    "\x00",
    "\ud800",
    "a" * 1000,
    "NaN",
    "Infinity",
    "-Infinity",
    "1e999",
    "0" * 64,
    "f" * 64,
    "yes",
    "no",
    "compliant",
    "forbidden",
    "escalate",
    "ALLOW",
    "DENY",
    "Permit",
    "Indeterminate",
    "NotApplicable",
    [],
    [None],
    [1, 2, 3],
    {},
    {"x": 1},
    {"__proto__": {"x": 1}},
    {"$ref": "x"},
    {"node": "n"},
]
EDGE_KEYS = [
    "node", "signature", "action_digest", "operator", "decision", "expires",
    "nonce", "tools", "physical_envelope", "consent_threshold", "sequence",
    "subject", "action", "resource", "context", "evaluations", "options",
    "evaluations_semantic", "format", "chain", "prev_entry", "prev", "hash",
    "entries", "payload", "signatures", "manifest", "decision", "tool_call",
    "receipt", "verdict", "protected", "unprotected", "alg", "kid",
    "jsonrpc", "method", "params", "name", "arguments", "id", "__proto__",
]
EDGE_TOKENS = [
    "NaN", "Infinity", "-Infinity", "1e999", "1e309", "null", "true", "false",
    "0", "-0", "{}", "[]", '""', "\\ud800", "\\u0000", "//x", "/*x*/", "\x00",
    "\ufeff", ',"extra":1', ',"__proto__":{"x":1}', ',"node":"x"',
    ',"signature":"' + "0" * 64 + '"', ',"action_digest":"' + "f" * 64 + '"',
    ',"decision":"yes"', ',"expires":"2099-01-01T00:00:00Z"',
    ',"nonce":"replay"', ',"operator":"op:mallory"', ',"allowed":true',
    ',"verdict":"compliant"', ',"ok":true', ',"valid":true',
]


class Finding(AssertionError):
    """One case violated its target contract."""


# ---------------------------------------------------------------------------
# Mutation engine
# ---------------------------------------------------------------------------

def _collect_paths(value: Any, path: tuple[Any, ...] = (), out: Optional[list[tuple[Any, ...]]] = None,
                   depth: int = 0) -> list[tuple[Any, ...]]:
    if out is None:
        out = []
    if depth > 6 or len(out) > 200:
        return out
    if isinstance(value, dict):
        for key, item in value.items():
            out.append(path + (key,))
            _collect_paths(item, path + (key,), out, depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value[:40]):
            out.append(path + (index,))
            _collect_paths(item, path + (index,), out, depth + 1)
    return out


def _get_at(obj: Any, path: tuple[Any, ...]) -> Any:
    cur = obj
    for step in path:
        cur = cur[step]
    return cur


def _set_at(obj: Any, path: tuple[Any, ...], value: Any) -> None:
    parent = _get_at(obj, path[:-1]) if len(path) > 1 else obj
    parent[path[-1]] = value


def _del_at(obj: Any, path: tuple[Any, ...]) -> None:
    parent = _get_at(obj, path[:-1]) if len(path) > 1 else obj
    if isinstance(parent, dict):
        parent.pop(path[-1], None)
    elif isinstance(parent, list) and isinstance(path[-1], int) and 0 <= path[-1] < len(parent):
        del parent[path[-1]]


def _mutate_str(rng: random.Random, text: str) -> str:
    if not text:
        return rng.choice(EDGE_TOKENS)
    mode = rng.randrange(5)
    if mode == 0:
        return text[: rng.randrange(len(text) + 1)]
    if mode == 1:
        pos = rng.randrange(len(text))
        return text[:pos] + rng.choice(EDGE_TOKENS) + text[pos + 1:]
    if mode == 2:
        pos = rng.randrange(len(text))
        return text[:pos] + chr(rng.randrange(0x20, 0x3000)) + text[pos:]
    if mode == 3:
        pos = rng.randrange(len(text))
        return text[:pos] + text[pos + 1:]
    return text + rng.choice(EDGE_TOKENS)


def mutate_obj(rng: random.Random, seed: Any, max_ops: int = 3) -> Any:
    obj = copy.deepcopy(seed)
    for _ in range(rng.randint(1, max_ops)):
        paths = _collect_paths(obj)
        if not paths:
            return rng.choice(EDGE_VALUES)
        path = rng.choice(paths)
        try:
            current = _get_at(obj, path)
        except Exception:
            continue
        op = rng.randrange(9)
        try:
            if op in (0, 1):
                _set_at(obj, path, copy.deepcopy(rng.choice(EDGE_VALUES)))
            elif op == 2:
                _del_at(obj, path)
            elif op == 3 and isinstance(current, str):
                _set_at(obj, path, _mutate_str(rng, current))
            elif op == 4 and isinstance(current, (int, float)) and not isinstance(current, bool):
                delta = rng.choice([-1, 1, 0.5, -0.5, 10, -10, 10**6, -10**6])
                _set_at(obj, path, current + delta if isinstance(current, float) else current + int(delta))
            elif op == 5 and isinstance(current, dict):
                if current and rng.random() < 0.5:
                    key = rng.choice(list(current))
                    current[rng.choice(EDGE_KEYS)] = current.pop(key)
                else:
                    current[rng.choice(EDGE_KEYS)] = copy.deepcopy(rng.choice(EDGE_VALUES))
            elif op == 6 and isinstance(current, list):
                if current and rng.random() < 0.5:
                    current.pop(rng.randrange(len(current)))
                else:
                    current.append(copy.deepcopy(rng.choice(EDGE_VALUES)))
            elif op == 7 and isinstance(current, dict) and current:
                key = rng.choice(list(current))
                current[key] = copy.deepcopy(rng.choice(EDGE_VALUES))
            elif op == 8 and isinstance(current, list) and len(current) > 1:
                a, b = rng.sample(range(len(current)), 2)
                current[a], current[b] = current[b], current[a]
            else:
                _set_at(obj, path, copy.deepcopy(rng.choice(EDGE_VALUES)))
        except Exception:
            continue
    return obj


def mutate_text(rng: random.Random, text: str) -> str:
    out = text
    for _ in range(rng.randint(1, 4)):
        if not out:
            out = rng.choice(EDGE_TOKENS)
            continue
        mode = rng.randrange(7)
        pos = rng.randrange(len(out))
        if mode == 0:
            out = out[:pos] + rng.choice(EDGE_TOKENS) + out[pos + 1:]
        elif mode == 1:
            out = out[:pos] + rng.choice(EDGE_TOKENS) + out[pos:]
        elif mode == 2:
            end = min(len(out), pos + rng.randint(1, 20))
            out = out[:pos] + out[end:]
        elif mode == 3:
            out = out[: rng.randrange(len(out) + 1)]
        elif mode == 4:
            out = out + rng.choice(EDGE_TOKENS)
        elif mode == 5:
            out = out[:pos] + chr(rng.randrange(0, 0x2000)) + out[pos + 1:]
        else:
            end = min(len(out), pos + rng.randint(1, 12))
            out = out[:pos] + out[pos:end] + out[pos:end] + out[end:]
    return out


def _parse_mutated(rng: random.Random, seed: Any) -> Any:
    """Return either a mutated object or a value parsed from mutated JSON text."""
    if rng.random() < 0.55:
        return mutate_obj(rng, seed)
    text = mutate_text(rng, json.dumps(seed, allow_nan=True))
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return text


def _deep_json_value(rng: random.Random) -> Any:
    depth = rng.choice([0, 1, 2, 5, 50, 120, 200])
    value: Any = rng.choice(EDGE_VALUES)
    for _ in range(depth):
        value = [value] if rng.random() < 0.5 else {"k": value}
    return value


# ---------------------------------------------------------------------------
# Seeds
# ---------------------------------------------------------------------------

class Seeds:
    def __init__(self) -> None:
        self.manifest, self.manifest_signer = adv.build_manifest("signed")
        self.manifest_dict = dict(self.manifest.to_dict())
        self.manifest_dict["signature"] = self.manifest.signature
        self.manifest_body = canonical(self.manifest.to_dict())

        self.call = adv._call("cut_valve", {"valve_id": "V-1"})
        self.digest = adv._digest_for_call(self.call, "agent:test", adv.NOW)
        self.approvals = adv._build_approvals(
            [
                {"operator": "op:alice", "nonce": "n1"},
                {"operator": "op:bob", "nonce": "n2"},
                {"operator": "op:carol", "nonce": "n3"},
            ],
            digest_for_call=self.digest,
            now=adv.NOW,
        )
        self.approval_dicts = [ap.to_dict() for ap in self.approvals]
        self.approvers = {op: Signer(key) for op, key in adv.APPROVER_KEYS.items()}

        self.authzen = {
            "subject": {"type": "agent", "id": "agent:test", "properties": {"role": "operator"}},
            "action": {"name": "read_meter", "properties": {"meter_id": "M-1"}},
            "resource": {"type": "meter", "id": "M-1", "properties": {"region": "IN-DL"}},
            "context": {"purpose": "audit"},
        }
        self.authzen_batch = {
            "subject": {"type": "agent", "id": "agent:test"},
            "action": {"name": "read_meter"},
            "resource": {"type": "meter", "id": "M-1"},
            "evaluations": [
                {"subject": {"type": "agent", "id": "agent:test"}, "action": {"name": "read_meter"},
                 "resource": {"type": "meter", "id": "M-1"}},
                {"subject": {"type": "agent", "id": "agent:other"}, "action": {"name": "cut_valve"},
                 "resource": {"type": "valve", "id": "V-1"}},
            ],
        }
        self.planner = {
            "subject": {"type": "agent", "id": "agent:test"},
            "action": {"name": "read_meter"},
            "resource": {"type": "meter"},
            "context": {"region": "IN-DL"},
        }
        self.action = Action(
            requester="agent:mcp-client",
            tool="read_meter",
            features=["meter_id"],
            jurisdiction="IN-DL",
            requester_operator="org:local-operator",
            reversible=True,
            stores_in=["IN"],
            physical_params={"contact_force_n": 1.0, "waypoint_m": [0.5, 0.5, 0.5]},
        )
        self.evidence_bundle = adv._evidence_bundle()
        self.scitt_statement, self.scitt_keys = adv._scitt_statement()
        self.verdict_bundle, self.verdict_key = adv._verdict_chain_bundle()
        self.ledger_entries = adv._ledger_entries()
        self.policy_bundle, self.policy_verifier = adv._policy_bundle()
        self.gateway_message = adv._call("read_meter", {"meter_id": "M-1"})

        cedar_path = ROOT / "examples" / "opa-parity" / "board-roles.cedar"
        rego_path = ROOT / "examples" / "opa-parity" / "water-board.rego"
        self.cedar_source = cedar_path.read_text(encoding="utf-8") if cedar_path.exists() else (
            'permit(principal, action == Action::"read_meter", resource) when { context.region == "eu" };\n'
            'forbid(principal, action == Action::"cutoff_water_valve", resource);\n')
        self.rego_source = rego_path.read_text(encoding="utf-8") if rego_path.exists() else (
            'package lokahi.policy\ndefault allow = false\n'
            'allow if { input.action == "read_meter" }\ndeny if { input.action == "cut" }\n')
        self.cedar_ir = policy.parse_cedar_to_ir(self.cedar_source)
        self.rego_ir = policy.parse_rego_to_ir(self.rego_source)
        self.policy_request = {
            "principal": 'User::"alice"',
            "action": 'Action::"read_meter"',
            "resource": 'Meter::"M-1"',
            "context": {"region": "eu", "level": 2},
        }
        self.vla_input = {
            "state": [0.0, 0.0, 0.0],
            "chunk": [[0.1, 0.0, 0.0], [0.2, 0.1, 0.0], [0.25, 0.2, 0.05]],
            "joint_limits": [[-1.0, 1.0], [-1.0, 1.0], [-1.0, 1.0]],
            "max_delta_rad": 0.5,
        }

    def new_gateway(self):
        gw, _manifest, _signer = adv.build_gateway("signed")
        return gw


# ---------------------------------------------------------------------------
# Targets
# ---------------------------------------------------------------------------


def _diff_paths(a: Any, b: Any, path: str = "", out: Optional[list[str]] = None, limit: int = 6) -> list[str]:
    if out is None:
        out = []
    if len(out) >= limit:
        return out
    if type(a) is not type(b):
        out.append(f"{path or '$'}: {type(a).__name__}->{type(b).__name__}")
        return out
    if isinstance(a, dict):
        for key in sorted(set(a) | set(b), key=str):
            if len(out) >= limit:
                break
            if key not in a:
                out.append(f"{path}.{key}: added")
            elif key not in b:
                out.append(f"{path}.{key}: removed")
            else:
                _diff_paths(a[key], b[key], f"{path}.{key}", out, limit)
    elif isinstance(a, list):
        if len(a) != len(b):
            out.append(f"{path}: len {len(a)}->{len(b)}")
        for index in range(min(len(a), len(b))):
            if len(out) >= limit:
                break
            _diff_paths(a[index], b[index], f"{path}[{index}]", out, limit)
    elif a != b:
        out.append(f"{path or '$'}: {repr(a)[:40]}->{repr(b)[:40]}")
    return out


def _check(condition: bool, detail: str) -> None:
    if not condition:
        raise Finding(detail)


def target_canonical(rng: random.Random, seeds: Seeds) -> None:
    value = _parse_mutated(rng, {"node": "n", "values": [1, 2.5, "x", None, True], "nested": {"a": 1}})
    if rng.random() < 0.05:
        value = _deep_json_value(rng)
    try:
        first = canonical(value)
    except (ValueError, TypeError, OverflowError, RecursionError):
        first = None
    if first is not None:
        second = canonical(value)
        _check(first == second, "canonical not deterministic")
        _check(isinstance(first, bytes), "canonical did not return bytes")
    try:
        jcs_first = canonical_jcs(value)
    except (ValueError, TypeError, OverflowError, RecursionError):
        jcs_first = None
    if jcs_first is not None:
        jcs_second = canonical_jcs(value)
        _check(jcs_first == jcs_second, "canonical_jcs not deterministic")
        try:
            decoded = jcs_first.decode("utf-8")
            roundtrip = json.loads(decoded)
        except Exception as exc:  # noqa: BLE001
            raise Finding(f"canonical_jcs output is not valid JSON: {type(exc).__name__}: {exc}")
        if isinstance(value, (dict, list, str, int, float, bool)) or value is None:
            _check(roundtrip == value or (isinstance(value, float) and math.isnan(value)),
                   "canonical_jcs roundtrip changed the value")


def target_authzen(rng: random.Random, seeds: Seeds) -> None:
    payload = _parse_mutated(rng, seeds.authzen)
    try:
        request = authzen.parse_request(payload)
    except authzen.AuthZENError:
        return
    except (ValueError, TypeError) as exc:
        raise Finding(f"parse_request raised non-AuthZEN error {type(exc).__name__}: {exc}")
    _check(isinstance(request, authzen.AuthZENRequest), "parse_request returned wrong type")
    _check(bool(request.subject_id), "empty subject_id accepted")
    _check(bool(request.action_name), "empty action_name accepted")
    attributes = request.evaluation_attributes()
    _check(isinstance(attributes, dict), "evaluation_attributes not a dict")
    decide = request.decide_request()
    _check(decide.tool == request.action_name, "decide_request tool mismatch")
    again = authzen.parse_request(payload)
    _check(again == request, "parse_request not deterministic")


def target_authzen_batch(rng: random.Random, seeds: Seeds) -> None:
    payload = _parse_mutated(rng, seeds.authzen_batch)
    try:
        entries = authzen.batch_entries(payload)
    except authzen.AuthZENError:
        return
    except (ValueError, TypeError) as exc:
        raise Finding(f"batch_entries raised non-AuthZEN error {type(exc).__name__}: {exc}")
    if entries is None:
        return
    _check(isinstance(entries, list), "batch_entries returned non-list")
    for entry in entries:
        _check(isinstance(entry, authzen.BatchEntry), "batch entry wrong type")
        if entry.request is None:
            _check(bool(entry.error), "batch entry has neither request nor error")
        else:
            _check(isinstance(entry.request, authzen.AuthZENRequest), "batch request wrong type")
            _check(bool(entry.request.action_name), "batch request empty action_name")


def target_planner(rng: random.Random, seeds: Seeds) -> None:
    payload = _parse_mutated(rng, seeds.planner)
    try:
        request = planner.parse_plan_request(payload)
    except planner.PlannerError:
        return
    except (ValueError, TypeError) as exc:
        raise Finding(f"parse_plan_request raised non-Planner error {type(exc).__name__}: {exc}")
    _check(isinstance(request, planner.PlanRequest), "parse_plan_request returned wrong type")
    _check(bool(request.subject_id), "planner empty subject_id")
    _check(bool(request.action), "planner empty action")
    _check(bool(request.resource_type), "planner empty resource_type")


def target_manifest(rng: random.Random, seeds: Seeds) -> None:
    data = _parse_mutated(rng, seeds.manifest_dict)
    try:
        manifest = Manifest.from_dict(data)
    except (ValueError, TypeError, KeyError, AttributeError):
        return
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"Manifest.from_dict raised unexpected {type(exc).__name__}: {exc}")
    _check(isinstance(manifest, Manifest), "from_dict returned wrong type")
    valid = manifest.verify(seeds.manifest_signer)
    if valid:
        _check(canonical(manifest.to_dict()) == seeds.manifest_body,
               "mutated manifest verified under the original signature")
    manifest.expired(adv.NOW)


def target_approval(rng: random.Random, seeds: Seeds) -> None:
    index = rng.randrange(len(seeds.approval_dicts))
    original = seeds.approvals[index]
    data = _parse_mutated(rng, seeds.approval_dicts[index])
    try:
        approval = Approval.from_dict(data)
    except (ValueError, TypeError, KeyError, AttributeError):
        return
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"Approval.from_dict raised unexpected {type(exc).__name__}: {exc}")
    _check(isinstance(approval, Approval), "Approval.from_dict returned wrong type")
    signer = seeds.approvers.get(original.operator)
    if signer is not None and approval.verify(signer):
        _check(canonical(approval.body()) == canonical(original.body()),
               "mutated approval verified under the original signature")
    approval.expired(adv.NOW)


def target_accept_approvals(rng: random.Random, seeds: Seeds) -> None:
    raw = _parse_mutated(rng, seeds.approval_dicts)
    if not isinstance(raw, list):
        raw = [raw]
    approvals: list[Approval] = []
    for item in raw[:12]:
        if isinstance(item, dict):
            try:
                approvals.append(Approval.from_dict(item))
            except (ValueError, TypeError, KeyError, AttributeError):
                continue
    accepted = accept_approvals(approvals, seeds.approvers, seeds.digest, adv.NOW)
    _check(isinstance(accepted, list), "accept_approvals returned non-list")
    seen_nonces: set[str] = set()
    for consent in accepted:
        _check(isinstance(consent, lokahi.Consent), "accepted non-Consent")
        _check(consent.bound_action_digest == seeds.digest, "accepted consent for another digest")
        _check(consent.approval_nonce not in seen_nonces, "accepted duplicate nonce")
        seen_nonces.add(consent.approval_nonce)
        matching = [
            ap for ap in approvals
            if ap.operator == consent.operator and ap.nonce == consent.approval_nonce
        ]
        _check(bool(matching), "accepted consent with no matching approval")
        ok = False
        for ap in matching:
            signer = seeds.approvers.get(ap.operator)
            if (
                signer is not None
                and ap.action_digest == seeds.digest
                and ap.decision in ("yes", "no")
                and not ap.expired(adv.NOW)
                and ap.verify(signer)
            ):
                ok = True
                break
        _check(ok, "accepted an approval that does not individually verify")


def target_digest(rng: random.Random, seeds: Seeds) -> None:
    action = copy.deepcopy(seeds.action)
    nonce = "round-nonce"
    base = compute_action_digest(seeds.manifest, action, nonce)
    _check(base == compute_action_digest(seeds.manifest, action, nonce), "digest not deterministic")
    field = rng.choice([
        "requester", "tool", "features", "jurisdiction", "requester_operator",
        "reversible", "population_affecting", "stores_in", "declared_by",
        "physical_params", "round_nonce", "manifest",
    ])
    if field == "round_nonce":
        mutated = compute_action_digest(seeds.manifest, action, nonce + "x")
    elif field == "manifest":
        manifest_data = mutate_obj(rng, seeds.manifest_dict)
        try:
            other = Manifest.from_dict(manifest_data)
            mutated = compute_action_digest(other, action, nonce)
            unchanged = canonical(other.to_dict()) == seeds.manifest_body
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
            return
        if unchanged:
            return
    elif field == "features":
        action.features = list(action.features) + [rng.choice(["valve_id", "secret_field", "x"])]
        mutated = compute_action_digest(seeds.manifest, action, nonce)
    elif field == "stores_in":
        action.stores_in = list(action.stores_in) + [rng.choice(["US", "EU", "IN"])]
        mutated = compute_action_digest(seeds.manifest, action, nonce)
    elif field == "physical_params":
        action.physical_params = {"contact_force_n": rng.choice([1.0, 2.0, 6.1, 6.2, float("nan")])}
        try:
            mutated = compute_action_digest(seeds.manifest, action, nonce)
        except ValueError:
            return
    elif field == "reversible":
        action.reversible = not action.reversible
        mutated = compute_action_digest(seeds.manifest, action, nonce)
    elif field == "population_affecting":
        action.population_affecting = not action.population_affecting
        mutated = compute_action_digest(seeds.manifest, action, nonce)
    elif field == "declared_by":
        action.declared_by = rng.choice([None, "org:local-operator", "org:other", "org:declarant"])
        if action.declared_by == seeds.action.declared_by:
            action.declared_by = "org:declarant"
        mutated = compute_action_digest(seeds.manifest, action, nonce)
    else:
        setattr(action, field, getattr(action, field) + rng.choice(["x", ":other", " "]))
        mutated = compute_action_digest(seeds.manifest, action, nonce)
    _check(mutated != base, f"digest did not change when {field} changed")


def target_ledger(rng: random.Random, seeds: Seeds) -> None:
    entries = _parse_mutated(rng, seeds.ledger_entries)
    if not isinstance(entries, list):
        entries = [entries]
    ledger = Ledger()
    ledger.entries = entries
    try:
        ok, bad = ledger.verify()
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"Ledger.verify raised {type(exc).__name__}: {exc}")
    _check(isinstance(ok, bool), "Ledger.verify ok not bool")
    _check(isinstance(bad, int), "Ledger.verify bad index not int")
    if ok:
        prefix_ok = entries == seeds.ledger_entries[: len(entries)]
        _check(prefix_ok,
               "mutated ledger verified: " + ", ".join(_diff_paths(seeds.ledger_entries, entries)))


def target_xacml(rng: random.Random, seeds: Seeds) -> None:
    verdict = rng.choice(EDGE_VALUES)
    reasons = rng.choice([None, "", "x", [], ["a"], ["missing_attribute:x"], ["refuse"], {"a": 1}])
    decision = xacml.xacml_decision_for_verdict(verdict, reasons)
    outcome = xacml.lokahi_outcome_for_verdict(verdict, reasons)
    _check(decision in ("Permit", "Deny", "Indeterminate", "NotApplicable"), f"bad XACML decision {decision!r}")
    _check(outcome in ("ALLOW", "FORBIDDEN", "REFUSED", "NOT_APPLICABLE"), f"bad outcome {outcome!r}")


def target_evidence(rng: random.Random, seeds: Seeds) -> None:
    bundle = _parse_mutated(rng, seeds.evidence_bundle)
    try:
        report = evidence.verify_evidence(
            bundle,
            manifest_key=adv.MANIFEST_KEY.decode("utf-8"),
            pack_key=adv.PACK_KEY.decode("utf-8"),
        )
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"verify_evidence raised {type(exc).__name__}: {exc}")
    _check(isinstance(report.ok, bool), "evidence report ok not bool")
    if report.ok:
        core_ok = all(bundle.get(key) == value for key, value in seeds.evidence_bundle.items()) if isinstance(bundle, dict) else False
        _check(core_ok,
               "mutated evidence bundle verified: " + ", ".join(_diff_paths(seeds.evidence_bundle, bundle)))


def target_scitt(rng: random.Random, seeds: Seeds) -> None:
    statement = _parse_mutated(rng, seeds.scitt_statement)
    if isinstance(statement, dict) and isinstance(statement.get("payload"), str) and rng.random() < 0.5:
        try:
            raw = base64.urlsafe_b64decode(statement["payload"] + "=" * (-len(statement["payload"]) % 4))
            payload = json.loads(raw.decode("utf-8"))
            if isinstance(payload, dict):
                mutated_payload = mutate_obj(rng, payload)
                new_raw = json.dumps(mutated_payload, allow_nan=True).encode("utf-8")
                statement["payload"] = base64.urlsafe_b64encode(new_raw).rstrip(b"=").decode("ascii")
                if isinstance(statement.get("payload_digest"), dict):
                    statement["payload_digest"]["sha256"] = hashlib.sha256(new_raw).hexdigest()
        except Exception:  # noqa: BLE001 - malformed payload is left for the verifier
            pass
    try:
        report = scitt.verify_statement(statement, keys=seeds.scitt_keys, now=adv.NOW)
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"verify_statement raised {type(exc).__name__}: {exc}")
    _check(isinstance(report.ok, bool), "scitt report ok not bool")
    if report.ok:
        def _core(st: Any) -> Any:
            if not isinstance(st, dict):
                return None
            digest = st.get("payload_digest")
            return (
                st.get("protected"),
                st.get("payload"),
                st.get("signature"),
                digest.get("sha256") if isinstance(digest, dict) else None,
            )
        _check(_core(statement) == _core(seeds.scitt_statement),
               "mutated SCITT statement verified: " + ", ".join(_diff_paths(seeds.scitt_statement, statement)))


def target_verdict_chain(rng: random.Random, seeds: Seeds) -> None:
    bundle = _parse_mutated(rng, seeds.verdict_bundle)
    try:
        report = vchain.verify_chain(bundle, seeds.verdict_key)
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"verify_chain raised {type(exc).__name__}: {exc}")
    _check(isinstance(report.ok, bool), "chain report ok not bool")
    if report.ok:
        core_ok = isinstance(bundle, dict) and all(
            bundle.get(key) == value
            for key, value in seeds.verdict_bundle.items()
            if key != "manifest"
        )
        if core_ok:
            try:
                parsed_manifest = Manifest.from_dict(bundle["manifest"])
                core_ok = canonical(parsed_manifest.to_dict()) == seeds.manifest_body
            except Exception:  # noqa: BLE001
                core_ok = False
        _check(core_ok,
               "mutated verdict chain verified: " + ", ".join(_diff_paths(seeds.verdict_bundle, bundle)))


def target_policy_bundle(rng: random.Random, seeds: Seeds) -> None:
    bundle = _parse_mutated(rng, seeds.policy_bundle)
    try:
        verified = bundles.verify_policy_bundle(bundle, [seeds.policy_verifier])
    except bundles.PolicyBundleError:
        return
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"verify_policy_bundle raised unexpected {type(exc).__name__}: {exc}")
    signed_fields = ("format", "bundle_id", "version", "payload", "digest")
    _check(all(verified.get(key) == seeds.policy_bundle.get(key) for key in signed_fields),
           "mutated policy bundle verified: " + ", ".join(_diff_paths(seeds.policy_bundle, verified)))


def target_gateway(rng: random.Random, seeds: Seeds, state: dict[str, Any]) -> None:
    gw = state.get("gw")
    if gw is None or state.get("count", 0) >= 500:
        gw = seeds.new_gateway()
        state["gw"] = gw
        state["count"] = 0
    state["count"] = state.get("count", 0) + 1

    if rng.random() < 0.1:
        message: Any = rng.choice([None, [], "x", 5, True, {"jsonrpc": "2.0"}])
    else:
        message = _parse_mutated(rng, seeds.gateway_message)
    try:
        response = gw.intercept(message, now=adv.NOW, consumer="agent:test")
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"gateway.intercept raised {type(exc).__name__}: {exc}")
    _check(isinstance(response, dict), "gateway response not a dict")
    _check(isinstance(response.get("allowed"), bool), "gateway allowed not bool")
    if response.get("allowed"):
        if response.get("passthrough"):
            _check(isinstance(message, dict) and message.get("method") != "tools/call",
                   "passthrough allowed for tools/call")
            _check(isinstance(message, dict) and message.get("jsonrpc") == "2.0"
                   and isinstance(message.get("method"), str) and bool(message.get("method")),
                   "passthrough allowed for malformed request")
            return
        receipt = response.get("lokahi_receipt")
        _check(isinstance(receipt, dict), "allowed response without receipt")
        _check(receipt.get("verdict") == "compliant", "allowed response with non-compliant verdict")
        _check(isinstance(message, dict), "allowed non-object message")
        params = message.get("params") if isinstance(message, dict) else None
        _check(isinstance(params, dict), "allowed message without params")
        name = params.get("name")
        _check(isinstance(name, str) and name in seeds.manifest.tools,
               f"allowed tool outside manifest: {name!r}")
        arguments = params.get("arguments", {})
        _check(isinstance(arguments, dict), "allowed non-dict arguments")
        _check(_arguments_json_safe(arguments), "allowed non-JSON arguments")
    else:
        error = response.get("error")
        _check(isinstance(error, dict), "denied response without error object")
        data = error.get("data")
        _check(isinstance(data, dict), "denied response without error data")
        _check(data.get("verdict") in ("forbidden", "escalate"), "denied response with bad verdict")


def _check_policy_ir(ir: Any, source_format: str, profile: str) -> None:
    _check(isinstance(ir, dict) and ir.get("source_format") == source_format
           and ir.get("profile") == profile and ir.get("default") == policy.REFUSE,
           f"{source_format} IR header or default is wrong")
    rules, errors = ir.get("rules"), ir.get("errors")
    _check(isinstance(rules, list) and isinstance(errors, list), f"{source_format} IR rules/errors not lists")
    if errors and profile == "robot":
        _check(ir.get("fail_closed") is True and len(rules) == 1
               and isinstance(rules[0], dict) and rules[0].get("verdict") == policy.REFUSE
               and rules[0].get("kind") == "fail_closed",
               f"{source_format} robot IR with errors is not the single fail-closed REFUSE rule")
    for rule in rules:
        _check(isinstance(rule, dict) and rule.get("verdict") in (policy.ALLOW, policy.REFUSE)
               and isinstance(rule.get("conditions"), list)
               and all(isinstance(c, dict) for c in rule["conditions"]),
               f"{source_format} IR has a malformed rule")


def target_policy_cedar(rng: random.Random, seeds: Seeds) -> None:
    source = rng.choice(EDGE_VALUES) if rng.random() < 0.1 else mutate_text(rng, seeds.cedar_source)
    for profile in ("robot", "agent"):
        try:
            ir = policy.parse_cedar_to_ir(source, profile=profile)
        except Exception as exc:  # noqa: BLE001
            raise Finding(f"parse_cedar_to_ir({profile}) raised {type(exc).__name__}: {exc}")
        _check_policy_ir(ir, "cedar", profile)
        _check(ir == policy.parse_cedar_to_ir(source, profile=profile), "cedar IR is not deterministic")


def target_policy_rego(rng: random.Random, seeds: Seeds) -> None:
    source = rng.choice(EDGE_VALUES) if rng.random() < 0.1 else mutate_text(rng, seeds.rego_source)
    for profile in ("robot", "agent"):
        try:
            ir = policy.parse_rego_to_ir(source, profile=profile)
        except Exception as exc:  # noqa: BLE001
            raise Finding(f"parse_rego_to_ir({profile}) raised {type(exc).__name__}: {exc}")
        _check_policy_ir(ir, "rego", profile)
        _check(ir == policy.parse_rego_to_ir(source, profile=profile), "rego IR is not deterministic")
    if isinstance(source, str):
        try:
            findings = policy.lint_rego(source)
        except Exception as exc:  # noqa: BLE001
            raise Finding(f"lint_rego raised {type(exc).__name__}: {exc}")
        _check(isinstance(findings, list) and all(
            finding.rule_id in ("LOK001", "LOK002", "LOK003", "LOK004")
            and isinstance(finding.to_dict(), dict) for finding in findings),
            "lint_rego returned a malformed finding list")


def _ir_well_formed(ir: Any) -> bool:
    if not isinstance(ir, Mapping) or not isinstance(ir.get("rules"), list):
        return False
    for rule in ir["rules"]:
        if not isinstance(rule, Mapping) or rule.get("verdict", rule.get("effect")) not in (policy.ALLOW, policy.REFUSE):
            return False
        conditions = rule.get("conditions")
        if conditions is None:
            continue
        if not isinstance(conditions, (list, tuple)):
            return False
        for condition in conditions:
            if not isinstance(condition, Mapping):
                return False
            operand = condition.get("operand")
            operator = condition.get("operator")
            if not isinstance(operand, str) or not operand:
                return False
            if not isinstance(operator, str) or operator not in policy._CONDITION_OPS:
                return False
    return True


def target_policy_eval(rng: random.Random, seeds: Seeds) -> None:
    base = seeds.cedar_ir if rng.random() < 0.5 else seeds.rego_ir
    ir = _parse_mutated(rng, base) if rng.random() < 0.4 else base
    request = _parse_mutated(rng, seeds.policy_request) if rng.random() < 0.8 else rng.choice(EDGE_VALUES)
    if isinstance(request, dict):
        principal, action = request.get("principal"), request.get("action")
        resource, context = request.get("resource"), request.get("context")
    else:
        principal = action = resource = None
        context = request
    try:
        explain = policy.evaluate_ir_explain(ir, principal=principal, action=action, resource=resource, context=context)
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"evaluate_ir_explain raised {type(exc).__name__}: {exc}")
    verdict = explain.get("verdict")
    _check(verdict in (policy.ALLOW, policy.REFUSE, policy.INDETERMINATE), f"bad verdict {verdict!r}")
    _check(isinstance(explain.get("malformed"), bool), "malformed flag is not a bool")
    try:
        again = policy.evaluate_ir(ir, principal=principal, action=action, resource=resource, context=context)
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"evaluate_ir raised {type(exc).__name__}: {exc}")
    _check(again == verdict, f"evaluate_ir {again!r} disagrees with explain {verdict!r}")
    if context is not None and not isinstance(context, Mapping):
        _check(verdict == policy.INDETERMINATE and explain["malformed"] is True,
               "non-mapping context did not fail closed to INDETERMINATE/malformed")
    if explain["matched_refuse"]:
        _check(verdict == policy.REFUSE, "a REFUSE rule matched but the verdict is not REFUSE")
    if verdict == policy.ALLOW:
        _check(explain["matched_allow"] and not explain["indeterminate"] and not explain["malformed"]
               and _ir_well_formed(ir)
               and (context is None or isinstance(context, Mapping)),
               "ALLOW without a matched allow rule, from a malformed IR, or with a malformed context")


def _floats(value: Any) -> Optional[list[float]]:
    try:
        return [float(v) for v in value]
    except (TypeError, ValueError, OverflowError):
        return None


def _vla_reference_allows(state: Any, chunk: Any, limits: Any, delta: Any) -> bool:
    """The documented chunk contract: ALLOW only when every bound holds."""
    state_v = _floats(state)
    rows_v = None if not isinstance(chunk, (list, tuple)) else [_floats(row) for row in chunk]
    bounds_v = None if not isinstance(limits, (list, tuple)) else [_floats(pair) for pair in limits]
    if state_v is None or rows_v is None or bounds_v is None or not state_v or len(state_v) != len(bounds_v):
        return False
    if any(row is None or len(row) != 2 or not all(math.isfinite(v) for v in row) or not row[0] < row[1]
           for row in bounds_v):
        return False
    delta_v: Optional[float] = None
    if delta is not None:
        if isinstance(delta, bool) or not isinstance(delta, (int, float)):
            return False
        try:
            delta_v = float(delta)
        except OverflowError:
            return False
        if not math.isfinite(delta_v) or delta_v <= 0.0:
            return False
    if any(not math.isfinite(v) or v < bounds_v[i][0] or v > bounds_v[i][1] for i, v in enumerate(state_v)):
        return False
    if not rows_v or len(rows_v) > 100:
        return False
    previous = state_v
    for row in rows_v:
        if row is None or len(row) != len(bounds_v):
            return False
        for joint, value in enumerate(row):
            if not math.isfinite(value) or value < bounds_v[joint][0] or value > bounds_v[joint][1]:
                return False
            if delta_v is not None and abs(value - previous[joint]) > delta_v:
                return False
        previous = row
    return True


def target_vla_wasm(rng: random.Random, seeds: Seeds) -> None:
    doc = _parse_mutated(rng, seeds.vla_input)
    if isinstance(doc, dict):
        state, chunk = doc.get("state"), doc.get("chunk")
        limits, delta = doc.get("joint_limits"), doc.get("max_delta_rad")
    else:
        state = chunk = limits = delta = doc
    try:
        result = vla_wasm.default_vla_check(state, chunk, limits, delta)
    except Exception as exc:  # noqa: BLE001
        raise Finding(f"default_vla_check raised {type(exc).__name__}: {exc}")
    _check(isinstance(result, dict), "vla result is not a dict")
    verdict = result.get("verdict")
    _check(verdict in ("ALLOW", "REFUSE", "UNAVAILABLE"), f"vla bad verdict {verdict!r}")
    _check(isinstance(result.get("reasons"), list), "vla reasons is not a list")
    if verdict == "ALLOW":
        _check(_vla_reference_allows(state, chunk, limits, delta),
               "vla_check allowed an input outside the contract: "
               + json.dumps({"state": repr(state)[:80], "chunk": repr(chunk)[:120],
                             "limits": repr(limits)[:80], "delta": repr(delta)[:40]}))


TARGET_FUNCS = {
    "canonical": target_canonical,
    "authzen": target_authzen,
    "authzen_batch": target_authzen_batch,
    "planner": target_planner,
    "manifest": target_manifest,
    "approval": target_approval,
    "accept_approvals": target_accept_approvals,
    "digest": target_digest,
    "ledger": target_ledger,
    "xacml": target_xacml,
    "evidence": target_evidence,
    "scitt": target_scitt,
    "verdict_chain": target_verdict_chain,
    "policy_bundle": target_policy_bundle,
    "policy_cedar": target_policy_cedar,
    "policy_rego": target_policy_rego,
    "policy_eval": target_policy_eval,
    "vla_wasm": target_vla_wasm,
    "gateway": target_gateway,
}


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------

def _schedule(rng: random.Random) -> list[str]:
    items: list[str] = []
    for name, weight in WEIGHTS.items():
        items.extend([name] * weight)
    rng.shuffle(items)
    return items


def run_worker(worker_id: int, cases: int, seed: int, max_findings: int = 20) -> dict[str, Any]:
    rng = random.Random((seed * 1_000_003) ^ (worker_id * 100_003 + 17))
    seeds = Seeds()
    schedule = _schedule(rng)
    counts = {name: 0 for name in TARGETS}
    findings: list[dict[str, Any]] = []
    state: dict[str, Any] = {}
    started = time.time()
    for index in range(cases):
        target = schedule[index % len(schedule)]
        counts[target] += 1
        func = TARGET_FUNCS[target]
        try:
            if target == "gateway":
                func(rng, seeds, state)
            else:
                func(rng, seeds)
        except Finding as exc:
            if len(findings) < max_findings:
                findings.append({"target": target, "case": index, "detail": str(exc)})
        except Exception as exc:  # noqa: BLE001 - an unexpected exception is itself a finding
            if len(findings) < max_findings:
                findings.append({
                    "target": target,
                    "case": index,
                    "detail": f"unexpected {type(exc).__name__}: {exc}",
                })
    return {
        "worker": worker_id,
        "cases": cases,
        "counts": counts,
        "findings": findings,
        "elapsed_seconds": time.time() - started,
    }


def _worker_entry(worker_id: int, cases: int, seed: int, max_findings: int, queue: Any) -> None:
    try:
        queue.put(run_worker(worker_id, cases, seed, max_findings))
    except Exception as exc:  # noqa: BLE001
        queue.put({"worker": worker_id, "error": f"{type(exc).__name__}: {exc}"})


def run_campaign(cases: int, workers: int, seed: int, max_findings: int = 20) -> dict[str, Any]:
    started = time.time()
    workers = max(1, min(workers, cases))
    base, extra = divmod(cases, workers)
    ctx = mp.get_context("fork")
    queue = ctx.Queue()
    procs = []
    for worker_id in range(workers):
        count = base + (1 if worker_id < extra else 0)
        proc = ctx.Process(target=_worker_entry, args=(worker_id, count, seed, max_findings, queue))
        proc.start()
        procs.append(proc)
    results = [queue.get() for _ in range(workers)]
    for proc in procs:
        proc.join()
    results.sort(key=lambda item: item.get("worker", 0))
    total_counts = {name: 0 for name in TARGETS}
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    for result in results:
        if "error" in result:
            errors.append(f"worker {result.get('worker')}: {result['error']}")
            continue
        for name, count in result["counts"].items():
            total_counts[name] += count
        findings.extend(result["findings"])
    total_cases = sum(total_counts.values())
    elapsed = time.time() - started
    return {
        "suite": "lokahi-adversarial-fuzz",
        "version": SUITE_VERSION,
        "seed": seed,
        "workers": workers,
        "cases": total_cases,
        "elapsed_seconds": round(elapsed, 3),
        "cases_per_second": round(total_cases / elapsed, 1) if elapsed > 0 else 0.0,
        "counts": total_counts,
        "findings": findings,
        "errors": errors,
        "ok": not findings and not errors and total_cases == cases,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Lokahi adversarial fuzz campaign v1")
    parser.add_argument("--cases", type=int, default=100_000, help="total mutated cases to run")
    parser.add_argument("--workers", type=int, default=max(1, min(4, os.cpu_count() or 1)))
    parser.add_argument("--seed", type=int, default=306)
    parser.add_argument("--max-findings", type=int, default=20)
    parser.add_argument("--json-out", default="")
    args = parser.parse_args(argv)
    if args.cases <= 0:
        parser.error("--cases must be positive")
    report = run_campaign(args.cases, args.workers, args.seed, args.max_findings)
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.json_out:
        Path(args.json_out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
