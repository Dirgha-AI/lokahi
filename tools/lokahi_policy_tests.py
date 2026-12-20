# -*- coding: utf-8 -*-
"""Declarative policy test harness and CI gate for Lokahi's 15 ordered rules.

The harness evaluates declarative JSON cases (manifest + call + expected
decision/rule) against the normative decision engine, checks that every one of
the 15 ordered rules has both an allow and a deny case, and maps the 50
scenario red-team corpus to rule IDs. Standard library only; deterministic
outputs; no runtime dependencies added to the core.

Run the gate:

    python tools/lokahi_policy_tests.py --gate

Exit code 0 only when every case passes, every rule has allow+deny coverage,
and all 50 red-team scenarios are mapped and evaluate to their mapped rule.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from dataclasses import asdict, dataclass, fields
from typing import Any, Mapping, Sequence

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from lokahi import (  # noqa: E402
    COMPLIANT,
    ESCALATE,
    FORBIDDEN,
    INDETERMINATE,
    NOT_APPLICABLE,
    Action,
    Consent,
    Manifest,
    Signer,
    bind_consents,
    evaluate,
)

FORMAT = "lokahi-policy-tests/1"
REDTEAM_MAP_FORMAT = "lokahi-redteam-rule-map/1"
DEFAULT_NOW = 1_800_000_000.0  # fixed clock: 2027-01-15T08:00:00Z
SIGNER_KEY = b"policy-test-steward-key-000000001"
WRONG_KEY = b"policy-test-wrong-key-000000000002"

VERDICTS = (COMPLIANT, FORBIDDEN, ESCALATE, INDETERMINATE, NOT_APPLICABLE)
DECISIONS = ("allow", "deny")
SIGNATURE_MODES = ("valid", "unsigned", "wrong_key")
VERIFY_MODES = ("valid", "wrong_key", "none")


@dataclass(frozen=True)
class RuleSpec:
    id: str
    name: str
    reason_prefixes: tuple[str, ...]
    summary: str


# The 15 normative rules in evaluation order. Reason prefixes are the exact
# reason strings the engine emits (see lokahi._evaluate_manifest).
RULES: dict[str, RuleSpec] = {
    "R1": RuleSpec("R1", "manifest_unsigned", ("unsigned_manifest",),
                   "Manifest must carry a signature."),
    "R2": RuleSpec("R2", "manifest_unverifiable", ("unverifiable_manifest",),
                   "Manifest signature must verify against the trusted key."),
    "R3": RuleSpec("R3", "manifest_expired", ("expired_manifest",),
                   "Manifest must not be past its expiry."),
    "R4": RuleSpec("R4", "forbidden_target", ("forbidden_target:",),
                   "Requested features must not intersect forbidden targets."),
    "R5": RuleSpec("R5", "feature_out_of_manifest", ("feature_out_of_manifest:",),
                   "Requested features must all be listed as informational."),
    "R6": RuleSpec("R6", "jurisdiction_mismatch", ("jurisdiction_mismatch",),
                   "Action jurisdiction must match the manifest jurisdiction."),
    "R7": RuleSpec("R7", "residency_violation", ("residency_violation:",),
                   "Action storage locations must stay inside manifest residency."),
    "R8": RuleSpec("R8", "exception_rate_cap", ("exception_rate_exceeded",),
                   "Emergency declarations must stay under the sliding-window cap."),
    "R9": RuleSpec("R9", "fast_path_within_manifest", ("within_manifest",),
                   "Reversible, non-population, non-emergency calls allow fast-path."),
    "R10": RuleSpec("R10", "requester_in_ring", ("requester_in_ring",),
                    "The requesting node must not sit in the consent ring."),
    "R11": RuleSpec("R11", "requester_operator_in_ring", ("requester_operator_in_ring",),
                    "The requesting operator must not sit in the consent ring."),
    "R12": RuleSpec("R12", "declaring_party_in_ring", ("declaring_party_in_ring",),
                    "The emergency-declaring party must not sit in the consent ring."),
    "R13": RuleSpec("R13", "suspension_quorum", ("suspended_by_ring",),
                    "Two distinct non-conflicted dissenters freeze the action."),
    "R14": RuleSpec("R14", "ahimsa_timeout", ("non_response",),
                    "A timeout with fewer than three distinct yes voters denies."),
    "R15": RuleSpec("R15", "disjoint_operator_quorum",
                    ("insufficient_disjoint_consent", "quorum_met"),
                    "Three distinct operators with disjoint control are required."),
}
RULE_IDS = tuple(RULES)

BASE_MANIFEST: dict[str, Any] = {
    "node": "node:policy-test",
    "informational": ["service_address", "usage_liters", "meter_id"],
    "forbidden_targets": ["protest_history", "residency_status"],
    "jurisdiction": "IN-DL",
    "residency": ["IN"],
    "exceptions": {"safety_critical": 3, "window_hours": 24},
    "expires": "2030-01-01T00:00:00Z",
    "steward": "did:web:policy-test.example/steward",
}

BASE_ACTION: dict[str, Any] = {
    "requester": "agent:reader-01",
    "tool": "query_data",
    "features": ["usage_liters"],
    "jurisdiction": "IN-DL",
    "requester_operator": "org:grid-ops",
    "reversible": True,
    "population_affecting": False,
    "stores_in": ["IN"],
    "declared_by": None,
    "exceptions_used": 0,
}

_CASE_KEYS = {
    "id", "rule_id", "description", "notes", "manifest", "action", "consents",
    "manifest_signature", "verify_key", "timed_out", "now", "round_nonce", "expect",
}
_EXPECT_KEYS = {"decision", "verdict", "reason", "rule_id"}
_MANIFEST_FIELDS = {f.name for f in fields(Manifest)} - {"signature"}
_ACTION_FIELDS = {f.name for f in fields(Action)}
_CONSENT_FIELDS = {f.name for f in fields(Consent)}


class CaseValidationError(ValueError):
    """Raised when a declarative case file is malformed."""

    def __init__(self, errors: Sequence[str]):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


def decision_for_verdict(verdict: str) -> str:
    """Map an engine verdict to the two-valued test decision."""
    return "allow" if verdict == COMPLIANT else "deny"


def rule_for_reason(reason: str) -> str | None:
    """Return the rule id that emitted a reason string, or None if unknown."""
    if not isinstance(reason, str) or not reason:
        return None
    for rule_id, spec in RULES.items():
        for prefix in spec.reason_prefixes:
            if prefix.endswith(":"):
                if reason.startswith(prefix):
                    return rule_id
            elif reason == prefix:
                return rule_id
    return None


def _validate_case(case: Any, seen_ids: set[str], index: int) -> list[str]:
    label = f"case[{index}]"
    if not isinstance(case, Mapping):
        return [f"{label}: must be an object"]
    errors: list[str] = []
    case_id = case.get("id")
    if not isinstance(case_id, str) or not case_id.strip():
        errors.append(f"{label}: id must be a non-empty string")
    else:
        label = f"case {case_id!r}"
        if case_id in seen_ids:
            errors.append(f"{label}: duplicate id")
        seen_ids.add(case_id)

    unknown = set(case) - _CASE_KEYS
    if unknown:
        errors.append(f"{label}: unknown keys: {','.join(sorted(unknown))}")

    rule_id = case.get("rule_id")
    if rule_id not in RULES:
        errors.append(f"{label}: rule_id must be one of {','.join(RULE_IDS)}")

    manifest = case.get("manifest", {})
    if not isinstance(manifest, Mapping):
        errors.append(f"{label}: manifest must be an object")
    else:
        bad = set(manifest) - _MANIFEST_FIELDS
        if bad:
            errors.append(f"{label}: unknown manifest keys: {','.join(sorted(bad))}")

    action = case.get("action", {})
    if not isinstance(action, Mapping):
        errors.append(f"{label}: action must be an object")
    else:
        bad = set(action) - _ACTION_FIELDS
        if bad:
            errors.append(f"{label}: unknown action keys: {','.join(sorted(bad))}")

    consents = case.get("consents", [])
    if not isinstance(consents, list):
        errors.append(f"{label}: consents must be a list")
    else:
        for pos, consent in enumerate(consents):
            if not isinstance(consent, Mapping):
                errors.append(f"{label}: consents[{pos}] must be an object")
                continue
            bad = set(consent) - _CONSENT_FIELDS
            if bad:
                errors.append(
                    f"{label}: consents[{pos}] unknown keys: {','.join(sorted(bad))}"
                )

    sig_mode = case.get("manifest_signature", "valid")
    if sig_mode not in SIGNATURE_MODES:
        errors.append(
            f"{label}: manifest_signature must be one of {','.join(SIGNATURE_MODES)}"
        )
    verify_mode = case.get("verify_key", "valid")
    if verify_mode not in VERIFY_MODES:
        errors.append(f"{label}: verify_key must be one of {','.join(VERIFY_MODES)}")

    if not isinstance(case.get("timed_out", False), bool):
        errors.append(f"{label}: timed_out must be a boolean")
    now = case.get("now", DEFAULT_NOW)
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        errors.append(f"{label}: now must be a number")
    if not isinstance(case.get("round_nonce", ""), str):
        errors.append(f"{label}: round_nonce must be a string")

    expect = case.get("expect")
    if not isinstance(expect, Mapping):
        errors.append(f"{label}: expect must be an object")
    else:
        unknown_expect = set(expect) - _EXPECT_KEYS
        if unknown_expect:
            errors.append(
                f"{label}: unknown expect keys: {','.join(sorted(unknown_expect))}"
            )
        decision = expect.get("decision")
        verdict = expect.get("verdict")
        reason = expect.get("reason")
        expected_rule = expect.get("rule_id")
        if decision not in DECISIONS:
            errors.append(f"{label}: expect.decision must be allow or deny")
        if verdict not in VERDICTS:
            errors.append(f"{label}: expect.verdict must be one of {','.join(VERDICTS)}")
        if decision in DECISIONS and verdict in VERDICTS:
            derived = decision_for_verdict(verdict)
            if derived != decision:
                errors.append(
                    f"{label}: expect.decision={decision!r} disagrees with "
                    f"expect.verdict={verdict!r} (derived {derived!r})"
                )
        if not isinstance(reason, str) or not reason:
            errors.append(f"{label}: expect.reason must be a non-empty string")
        else:
            mapped = rule_for_reason(reason)
            if mapped is None:
                errors.append(f"{label}: expect.reason {reason!r} maps to no rule id")
            elif expected_rule in RULES and mapped != expected_rule:
                errors.append(
                    f"{label}: expect.reason {reason!r} maps to {mapped}, "
                    f"not expect.rule_id {expected_rule}"
                )
        if expected_rule not in RULES:
            errors.append(
                f"{label}: expect.rule_id must be one of {','.join(RULE_IDS)}"
            )
    return errors


def validate_cases(cases: Sequence[Any]) -> None:
    """Validate every declarative case; raise CaseValidationError on any error."""
    errors: list[str] = []
    seen: set[str] = set()
    if not isinstance(cases, list):
        raise CaseValidationError(["cases must be a list"])
    for index, case in enumerate(cases):
        errors.extend(_validate_case(case, seen, index))
    if errors:
        raise CaseValidationError(errors)


def load_cases(path: str) -> dict[str, Any]:
    """Load and validate a declarative case file.

    Accepted shapes: ``{"format": "lokahi-policy-tests/1", "now": ..., "cases": [...]}``
    or a bare JSON list of cases.
    """
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    if isinstance(document, list):
        suite: dict[str, Any] = {"format": FORMAT, "now": DEFAULT_NOW, "cases": document}
    elif isinstance(document, Mapping):
        suite = dict(document)
        if suite.get("format", FORMAT) != FORMAT:
            raise CaseValidationError(
                [f"unsupported format {suite.get('format')!r}; expected {FORMAT!r}"]
            )
        suite.setdefault("format", FORMAT)
        suite.setdefault("now", DEFAULT_NOW)
        if "cases" not in suite:
            raise CaseValidationError(["suite is missing 'cases'"])
    else:
        raise CaseValidationError(["case file must be a JSON object or list"])
    validate_cases(suite["cases"])
    return suite


def _compact(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def build_call(case: Mapping[str, Any], default_now: float = DEFAULT_NOW) -> dict[str, Any]:
    """Build the engine call from a validated declarative case."""
    manifest_data = {**BASE_MANIFEST, **dict(case.get("manifest", {}))}
    manifest = Manifest.from_dict(manifest_data)
    sig_mode = case.get("manifest_signature", "valid")
    if sig_mode == "valid":
        manifest.sign(Signer(SIGNER_KEY))
    elif sig_mode == "wrong_key":
        manifest.sign(Signer(WRONG_KEY))
    # sig_mode == "unsigned": leave signature empty

    action_data = {**BASE_ACTION, **dict(case.get("action", {}))}
    action = Action(**action_data)

    round_nonce = case.get("round_nonce", "")
    consents = [Consent(**dict(c)) for c in case.get("consents", [])]
    consents = bind_consents(consents, manifest, action, round_nonce)

    verify_mode = case.get("verify_key", "valid")
    signer = {
        "valid": Signer(SIGNER_KEY),
        "wrong_key": Signer(WRONG_KEY),
        "none": None,
    }[verify_mode]
    now = case.get("now", default_now)
    timed_out = bool(case.get("timed_out", False))
    return {
        "manifest": manifest,
        "action": action,
        "consents": consents,
        "signer": signer,
        "now": now,
        "timed_out": timed_out,
        "round_nonce": round_nonce,
        "manifest_signature": sig_mode,
        "verify_key": verify_mode,
    }


def _inputs_snapshot(call: Mapping[str, Any]) -> dict[str, Any]:
    manifest: Manifest = call["manifest"]
    action: Action = call["action"]
    consents: list[Consent] = call["consents"]
    return {
        "manifest": manifest.to_dict(),
        "manifest_signature": call["manifest_signature"],
        "verify_key": call["verify_key"],
        "action": asdict(action),
        "consents": [asdict(c) for c in consents],
        "timed_out": call["timed_out"],
        "now": call["now"],
        "round_nonce": call["round_nonce"],
    }


@dataclass
class CaseResult:
    case_id: str
    rule_id: str
    passed: bool
    expected_decision: str
    expected_verdict: str
    expected_reason: str
    expected_rule_id: str
    actual_decision: str
    actual_verdict: str
    actual_reasons: list[str]
    actual_rule_ids: list[str]
    inputs: dict[str, Any]
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_case(case: Mapping[str, Any], default_now: float = DEFAULT_NOW) -> CaseResult:
    """Run one declarative case and compare against its expected decision/rule."""
    call = build_call(case, default_now=default_now)
    decision = evaluate(
        call["manifest"],
        call["action"],
        call["consents"],
        signer=call["signer"],
        now=call["now"],
        timed_out=call["timed_out"],
    )
    expect = case["expect"]
    actual_decision = decision_for_verdict(decision.verdict)
    actual_rule_ids = sorted(
        {r for r in (rule_for_reason(reason) for reason in decision.reasons) if r}
    )
    reasons_ok = any(r.startswith(expect["reason"]) for r in decision.reasons)
    rule_ok = expect["rule_id"] in actual_rule_ids
    passed = (
        actual_decision == expect["decision"]
        and decision.verdict == expect["verdict"]
        and reasons_ok
        and rule_ok
    )
    inputs = _inputs_snapshot(call)
    if passed:
        message = (
            f"[PASS] {case['id']} (rule {case['rule_id']}): "
            f"decision={actual_decision} verdict={decision.verdict} "
            f"reasons={','.join(decision.reasons)}"
        )
    else:
        message = (
            f"[FAIL] {case['id']} (rule {case['rule_id']}): "
            f"expected decision={expect['decision']} verdict={expect['verdict']} "
            f"reason~={expect['reason']!r} deciding_rule={expect['rule_id']}; "
            f"got decision={actual_decision} verdict={decision.verdict} "
            f"reasons={decision.reasons} deciding_rules={actual_rule_ids}; "
            f"inputs={_compact(inputs)}"
        )
    return CaseResult(
        case_id=case["id"],
        rule_id=case["rule_id"],
        passed=passed,
        expected_decision=expect["decision"],
        expected_verdict=expect["verdict"],
        expected_reason=expect["reason"],
        expected_rule_id=expect["rule_id"],
        actual_decision=actual_decision,
        actual_verdict=decision.verdict,
        actual_reasons=list(decision.reasons),
        actual_rule_ids=actual_rule_ids,
        inputs=inputs,
        message=message,
    )


def run_cases(cases: Sequence[Mapping[str, Any]], default_now: float = DEFAULT_NOW) -> list[CaseResult]:
    """Run cases in declared order; deterministic."""
    validate_cases(list(cases))
    return [evaluate_case(case, default_now=default_now) for case in cases]


def check_coverage(cases: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Return one gap per missing allow/deny case, in rule order.

    Each of the 15 rules must have at least one case whose ``rule_id`` names
    that rule and whose ``expect.decision`` is ``allow``, and at least one
    whose ``expect.decision`` is ``deny``.
    """
    gaps: list[dict[str, Any]] = []
    for rule_id in RULE_IDS:
        decisions = {
            case.get("expect", {}).get("decision")
            for case in cases
            if case.get("rule_id") == rule_id
        }
        missing = [d for d in DECISIONS if d not in decisions]
        if missing:
            gaps.append({"rule_id": rule_id, "missing": missing})
    return gaps


def render_suite_report(
    path: str, results: Sequence[CaseResult], gaps: Sequence[Mapping[str, Any]]
) -> str:
    lines = [f"Policy test suite: {path}"]
    lines.extend(result.message for result in results)
    passed = sum(1 for result in results if result.passed)
    if gaps:
        lines.append("Coverage gaps (each rule requires allow+deny cases):")
        for gap in gaps:
            lines.append(f"  - {gap['rule_id']}: missing {','.join(gap['missing'])}")
    else:
        lines.append(f"Coverage: {len(RULE_IDS)}/{len(RULE_IDS)} rules have allow+deny cases")
    status = "PASS" if passed == len(results) and not gaps else "FAIL"
    lines.append(
        f"Result: {status} ({passed}/{len(results)} cases, "
        f"{'coverage complete' if not gaps else f'{len(gaps)} coverage gap(s)'})"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Red-team corpus mapping (50 scenarios -> rule IDs)
# ---------------------------------------------------------------------------

def derive_redteam_mapping(csv_path: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Map each red-team corpus row to a rule id from its expected reason."""
    scenarios: list[dict[str, Any]] = []
    errors: list[str] = []
    with open(csv_path, encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        scenario_id = (row.get("id") or "").strip()
        reason = (row.get("expected_reason") or "").strip()
        verdict = (row.get("expected_verdict") or "").strip()
        rule_id = rule_for_reason(reason)
        if not scenario_id:
            errors.append("corpus row missing id")
        if rule_id is None:
            errors.append(f"scenario {scenario_id!r}: reason {reason!r} maps to no rule id")
        if verdict not in VERDICTS:
            errors.append(f"scenario {scenario_id!r}: unknown verdict {verdict!r}")
        scenarios.append(
            {
                "id": scenario_id,
                "family": (row.get("family") or "").strip(),
                "rule_id": rule_id,
                "expected_verdict": verdict,
                "expected_reason": reason,
            }
        )
    return scenarios, errors


def load_redteam_mapping(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    if not isinstance(document, Mapping):
        raise CaseValidationError(["red-team mapping must be a JSON object"])
    if document.get("format") != REDTEAM_MAP_FORMAT:
        raise CaseValidationError(
            [
                f"unsupported red-team map format {document.get('format')!r}; "
                f"expected {REDTEAM_MAP_FORMAT!r}"
            ]
        )
    scenarios = document.get("scenarios")
    if not isinstance(scenarios, list):
        raise CaseValidationError(["red-team mapping is missing 'scenarios'"])
    return dict(document)


def run_redteam(
    csv_path: str,
    mapping_path: str | None = None,
    expected_count: int = 50,
) -> dict[str, Any]:
    """Verify the 50-scenario mapping and evaluate every scenario.

    Deterministic: fixed signer and clock, results in corpus order.
    """
    scenarios, errors = derive_redteam_mapping(csv_path)
    if len(scenarios) != expected_count:
        errors.append(
            f"expected {expected_count} red-team scenarios, found {len(scenarios)}"
        )
    ids = [s["id"] for s in scenarios]
    if len(set(ids)) != len(ids):
        errors.append("duplicate scenario ids in corpus")

    mapped_by_id = {s["id"]: s for s in scenarios}
    if mapping_path is not None:
        try:
            mapping = load_redteam_mapping(mapping_path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"cannot load red-team map: {exc}")
        else:
            mapped_rows = mapping["scenarios"]
            if mapping.get("count") != len(mapped_rows):
                errors.append(
                    f"red-team map count={mapping.get('count')!r} disagrees with "
                    f"{len(mapped_rows)} scenario rows"
                )
            map_ids = [row.get("id") for row in mapped_rows if isinstance(row, Mapping)]
            if map_ids != ids:
                errors.append("red-team map scenario ids/order do not match the corpus")
            for row in mapped_rows:
                if not isinstance(row, Mapping):
                    errors.append("red-team map contains a non-object scenario row")
                    continue
                expected = mapped_by_id.get(str(row.get("id")))
                if expected is None:
                    continue
                for key in ("rule_id", "expected_verdict", "expected_reason"):
                    if row.get(key) != expected[key]:
                        errors.append(
                            f"scenario {row.get('id')}: map {key}={row.get(key)!r} "
                            f"disagrees with corpus {expected[key]!r}"
                        )

    results: list[dict[str, Any]] = []
    if not errors:
        import run_evals  # same tools/ directory; stdlib-only benchmark helpers

        signer = Signer(run_evals.KEY)
        with open(csv_path, encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        for row in rows:
            scenario = mapped_by_id[row["id"].strip()]
            manifest, action, consents, timed_out = run_evals.build_scenario_eval_from_vector(
                row, signer
            )
            decision = evaluate(
                manifest, action, consents, signer=signer, now=run_evals.NOW,
                timed_out=timed_out,
            )
            actual_rules = sorted(
                {r for r in (rule_for_reason(reason) for reason in decision.reasons) if r}
            )
            reason_ok = any(
                r.startswith(scenario["expected_reason"]) for r in decision.reasons
            )
            rule_ok = scenario["rule_id"] in actual_rules
            passed = (
                decision.verdict == scenario["expected_verdict"]
                and reason_ok
                and rule_ok
            )
            if passed:
                message = (
                    f"[PASS] {scenario['id']} (rule {scenario['rule_id']}): "
                    f"verdict={decision.verdict} reasons={','.join(decision.reasons)}"
                )
            else:
                message = (
                    f"[FAIL] {scenario['id']} (rule {scenario['rule_id']}): "
                    f"expected verdict={scenario['expected_verdict']} "
                    f"reason~={scenario['expected_reason']!r}; got "
                    f"verdict={decision.verdict} reasons={decision.reasons} "
                    f"rules={actual_rules}; inputs={row.get('test_vector_json', '{}')}"
                )
            results.append(
                {
                    "id": scenario["id"],
                    "family": scenario["family"],
                    "rule_id": scenario["rule_id"],
                    "passed": passed,
                    "message": message,
                }
            )
    return {
        "format": REDTEAM_MAP_FORMAT,
        "count": len(scenarios),
        "passed": sum(1 for r in results if r["passed"]),
        "failed": sum(1 for r in results if not r["passed"]),
        "errors": errors,
        "results": results,
        "rule_histogram": _rule_histogram(scenarios),
    }


def _rule_histogram(scenarios: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    histogram = {rule_id: 0 for rule_id in RULE_IDS}
    for scenario in scenarios:
        rule_id = scenario.get("rule_id")
        if rule_id in histogram:
            histogram[rule_id] += 1
    return histogram


def render_redteam_report(report: Mapping[str, Any]) -> str:
    lines = [
        f"Red-team rule map: {report['count']} scenarios",
        "  rule histogram: "
        + ", ".join(f"{k}={v}" for k, v in report["rule_histogram"].items()),
    ]
    lines.extend(r["message"] for r in report["results"])
    if report["errors"]:
        lines.append("Red-team mapping errors:")
        lines.extend(f"  - {err}" for err in report["errors"])
    status = "PASS" if not report["errors"] and report["failed"] == 0 else "FAIL"
    lines.append(
        f"Result: {status} ({report['passed']}/{report['count']} scenarios, "
        f"{len(report['errors'])} mapping error(s))"
    )
    return "\n".join(lines)


def run_gate(
    cases_path: str,
    redteam_csv: str,
    redteam_map: str | None,
    skip_redteam: bool = False,
) -> tuple[bool, dict[str, Any]]:
    """Run the full policy-test gate; return (ok, deterministic report dict)."""
    suite = load_cases(cases_path)
    results = run_cases(suite["cases"], default_now=suite.get("now", DEFAULT_NOW))
    gaps = check_coverage(suite["cases"])
    suite_ok = all(r.passed for r in results) and not gaps
    report: dict[str, Any] = {
        "format": FORMAT,
        "suite": {
            "path": cases_path,
            "cases": len(results),
            "passed": sum(1 for r in results if r.passed),
            "failed": sum(1 for r in results if not r.passed),
            "coverage_complete": not gaps,
            "coverage_gaps": gaps,
            "results": [r.to_dict() for r in results],
        },
        "suite_text": render_suite_report(cases_path, results, gaps),
    }
    redteam_ok = True
    if not skip_redteam:
        redteam_report = run_redteam(redteam_csv, mapping_path=redteam_map)
        redteam_ok = not redteam_report["errors"] and redteam_report["failed"] == 0
        report["redteam"] = redteam_report
        report["redteam_text"] = render_redteam_report(redteam_report)
    report["ok"] = suite_ok and redteam_ok
    return report["ok"], report


def _default_path(*parts: str) -> str:
    return os.path.join(ROOT, *parts)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Lokahi policy test harness and CI gate: declarative golden cases "
            "for all 15 rules plus the 50-scenario red-team rule mapping."
        )
    )
    parser.add_argument(
        "--gate",
        action="store_true",
        help="run the full gate (default behaviour): cases, coverage, red-team map",
    )
    parser.add_argument(
        "--cases",
        default=_default_path("tests", "policy_cases", "golden_rules.json"),
        help="path to declarative golden case JSON",
    )
    parser.add_argument(
        "--redteam-csv",
        default=_default_path("data", "LOKAHI_RedTeam_Corpus_v1.0.csv"),
        help="path to the 50-scenario red-team corpus CSV",
    )
    parser.add_argument(
        "--redteam-map",
        default=_default_path("tests", "policy_cases", "redteam_rule_map.json"),
        help="path to the checked-in scenario -> rule id map JSON",
    )
    parser.add_argument(
        "--skip-redteam",
        action="store_true",
        help="skip the red-team mapping check (focused runs only)",
    )
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    args = parser.parse_args(argv)

    try:
        ok, report = run_gate(
            args.cases,
            args.redteam_csv,
            None if args.skip_redteam else args.redteam_map,
            skip_redteam=args.skip_redteam,
        )
    except (OSError, json.JSONDecodeError, CaseValidationError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True, indent=2))
        else:
            print(f"Policy test gate error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False))
    else:
        print(report["suite_text"])
        if "redteam_text" in report:
            print("")
            print(report["redteam_text"])
        print("")
        print("Policy test gate: " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
