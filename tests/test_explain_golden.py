# -*- coding: utf-8 -*-
"""Golden explain trace vectors: every manifest rule plus gateway/error layers."""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

from lokahi_explain import trace_id_for, validate_trace  # noqa: E402

VECTORS = ROOT / "tests" / "fixtures" / "explain_vectors"


def test_all_golden_vectors_validate_and_pin_trace_ids():
    files = sorted(VECTORS.glob("*.json"))
    assert len(files) >= 18
    rule_ids = set()
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        trace = data["trace"]
        assert validate_trace(trace) == [], (path.name, validate_trace(trace))
        assert trace["trace_id"] == trace_id_for(
            {k: v for k, v in trace.items() if k != "trace_id"}
        ), path.name
        rule_ids.add(trace["rule_id"])
    for expected in (
        "R1.manifest.unsigned", "R2.manifest.unverifiable", "R3.manifest.expired",
        "R4.forbidden_target", "R5.feature_out_of_manifest", "R5.physical_envelope",
        "R6.jurisdiction_mismatch", "R7.residency_violation", "R8.exception_rate_exceeded",
        "R9.within_manifest", "R10.requester_in_ring", "R11.requester_operator_in_ring",
        "R12.declaring_party_in_ring", "R13.suspended_by_ring", "R14.non_response",
        "R15.quorum", "G.tool_not_in_manifest", "G.malformed_arguments",
        "G.control_metadata", "G.argument_policy", "rule:boom",
    ):
        assert expected in rule_ids, expected


def test_golden_vector_trace_id_is_stable():
    data = json.loads((VECTORS / "R4_forbidden_target.json").read_text(encoding="utf-8"))
    assert data["trace"]["trace_id"].startswith("sha256:")
    assert data["trace"]["level"] == "fails"
    assert data["trace"]["steps"][0]["rule_id"] == "R4.forbidden_target"
