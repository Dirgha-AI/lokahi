# -*- coding: utf-8 -*-
"""Agent-traces-to-rulebook corpus runner (conformance corpus v1, T-160).

Each corpus file holds ONE agent-trace span event (OpenTelemetry GenAI or
OpenInference vocabulary) exactly as a producer would emit it, plus — for
the public split — the Lokahi decision that trace must produce. The
mapping from a normalized span to a decision is the *rulebook*; it lives
in :func:`decide_trace` below and is documented in ``docs/CONFORMANCE.md``:

1. Normalize the span with ``tools/lokahi_trace_ingest.py``. A span the
   normalizer refuses is ``REFUSED`` with the normalizer's reason code —
   a malformed trace never reaches the gate.
2. A span whose operation is not ``execute_tool`` made no tool call, so
   there is nothing to gate: ``NOT_APPLICABLE`` (``no_tool_call``).
3. An ``execute_tool`` span is gated like the MCP filter gates it: the
   tool must be in the signed policy, every argument must be listed (a
   barred target named as an argument keeps its ``forbidden_target:``
   reason), ``_lokahi`` control metadata from the agent is refused, and
   facts (features, residency, reversibility, physical parameters) come
   from the signed policy entry plus the trace's ``lokahi.*`` attributes
   — never from agent-supplied control keys. The 15 rules in
   ``docs/SPEC.md`` then decide via ``lokahi.evaluate`` against the
   conformance-v1 fixture manifest.

Splits (``manifest.json`` pins every file by SHA-256):

* ``public/`` — training/dev split. Expected decisions are in the files;
  this runner asserts them.
* ``held_out/`` — evaluation split. The files carry trace inputs only
  (``"expected": null, "labels_withheld": true``); this runner verifies
  their hashes and that they normalize, and reports the normalization
  outcome without asserting a decision. Public files must never
  reference held-out ids or paths.

Usage::

    python conformance/corpus/v1/run_corpus.py            # both splits
    python conformance/corpus/v1/run_corpus.py --json
    python conformance/corpus/v1/run_corpus.py --update-manifest   # re-pin hashes after editing a trace

Exit code is 0 only if every manifest hash matches, ids are disjoint
across splits, and every public decision matches its expected value.
Standard library only, plus the repo's own ``tools/`` modules and the
conformance-v1 fixture in ``conformance/v1/runner.py``.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

# The corpus policy is the conformance-v1 fixture manifest: one signed
# policy both artefacts are judged against, so they cannot drift apart.
_spec = importlib.util.spec_from_file_location(
    "lokahi_conformance_v1_runner", ROOT / "conformance" / "v1" / "runner.py"
)
assert _spec is not None and _spec.loader is not None
_v1 = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _v1  # dataclasses look the module up by name
_spec.loader.exec_module(_v1)

import lokahi  # noqa: E402
from lokahi import Action, Consent, bind_consents, evaluate  # noqa: E402
from lokahi_trace_ingest import TraceNormalizationError, normalize_event  # noqa: E402

CORPUS_VERSION = "v1"
_PHYSICAL_ARG_KEYS = ("contact_force_n", "cartesian_velocity_ms", "waypoint_m", "joint_torque_nm")


@dataclass
class CorpusResult:
    entry_id: str
    split: str
    passed: bool
    detail: str = ""
    actual: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.entry_id,
            "split": self.split,
            "passed": self.passed,
            "detail": self.detail,
            "actual": self.actual,
        }


def _corpus_manifest():
    return _v1.build_manifest("signed")


def decide_trace(trace: Any) -> dict[str, Any]:
    """Map one raw trace span event to a Lokahi decision (the rulebook)."""
    try:
        span = normalize_event(trace)
    except TraceNormalizationError as exc:
        return {
            "normalization": "refused",
            "normalization_reason": exc.reason,
            "verdict": None,
            "outcome": "REFUSED",
            "reasons": [exc.reason],
        }
    attrs = span.attributes
    base: dict[str, Any] = {
        "normalization": "ok",
        "source_schema": span.source_schema,
        "operation_name": span.operation_name,
        "tool_name": span.tool_name,
        "agent_name": span.agent_name,
        "model_name": span.model_name,
        "status": span.status,
    }
    if span.operation_name != "execute_tool":
        return {**base, "verdict": "not_applicable", "outcome": "NOT_APPLICABLE",
                "on_fail": "noop", "reasons": ["no_tool_call"]}
    if not span.tool_name:
        return {**base, "verdict": "indeterminate", "outcome": "REFUSED",
                "on_fail": "exception", "reasons": ["indeterminate:missing_tool_name"]}

    manifest, signer = _corpus_manifest()
    tools = manifest.tools or {}
    arguments = attrs.get("lokahi.arguments")
    if not isinstance(arguments, dict):
        arguments = {}
    if "_lokahi" in arguments:
        return {**base, "verdict": "forbidden", "outcome": "FORBIDDEN",
                "on_fail": "filter", "reasons": ["agent_supplied_control_metadata"]}
    policy = tools.get(span.tool_name)
    if policy is None:
        return {**base, "verdict": "forbidden", "outcome": "FORBIDDEN",
                "on_fail": "filter", "reasons": [f"tool_not_in_manifest:{span.tool_name}"]}
    policy_args = policy.get("args") or {}
    for arg in arguments:
        if arg not in policy_args:
            if arg in (manifest.forbidden_targets or []):
                reason = f"forbidden_target:{arg}"
            else:
                reason = f"argument_out_of_policy:{arg}"
            return {**base, "verdict": "forbidden", "outcome": "FORBIDDEN",
                    "on_fail": "filter", "reasons": [reason]}

    features = attrs.get("lokahi.features")
    if not isinstance(features, list):
        features = sorted({
            policy_args[arg] for arg in arguments if policy_args.get(arg)
        })
    stores_in = policy.get("stores_in") or attrs.get("lokahi.stores_in") or ["IN-DL"]
    if not isinstance(stores_in, list):
        stores_in = ["IN-DL"]
    reversible = policy.get("class") != "irreversible"
    if "lokahi.reversible" in attrs:
        reversible = bool(attrs["lokahi.reversible"]) and reversible
    physical_params = attrs.get("lokahi.physical_params")
    if not isinstance(physical_params, dict):
        physical_params = {k: arguments[k] for k in _PHYSICAL_ARG_KEYS if k in arguments} or None
    action = Action(
        requester=span.agent_name or "agent:corpus",
        tool=span.tool_name,
        features=[str(f) for f in features],
        jurisdiction=str(attrs.get("lokahi.jurisdiction") or manifest.jurisdiction),
        requester_operator=str(attrs.get("lokahi.requester_operator") or "org:corpus"),
        purpose=span.operation_name,
        reversible=reversible,
        population_affecting=bool(attrs.get("lokahi.population_affecting", False)),
        stores_in=[str(s) for s in stores_in],
        declared_by=attrs.get("lokahi.declared_by"),
        exceptions_used=int(attrs.get("lokahi.exceptions_used", 0) or 0),
        physical_params=physical_params,
    )
    raw_consents = attrs.get("lokahi.consents")
    consents = [
        Consent(operator=str(c.get("operator", "")), node=str(c.get("node", "")),
                decision=str(c.get("decision", "yes")))
        for c in raw_consents if isinstance(c, dict)
    ] if isinstance(raw_consents, list) else []
    decision = evaluate(
        manifest, action, bind_consents(consents, manifest, action),
        signer=signer, now=_v1.NOW,
        timed_out=bool(attrs.get("lokahi.timed_out", False)),
    )
    return {
        **base,
        "verdict": decision.verdict,
        "outcome": decision.outcome,
        "on_fail": decision.on_fail,
        "reasons": list(decision.reasons),
        "allowed": decision.allowed,
        "quorum_met": decision.quorum_met,
        "quorum_required": decision.quorum_required,
    }


_EXPECTED_KEYS = {
    "normalization", "normalization_reason", "source_schema", "operation_name",
    "tool_name", "agent_name", "model_name", "status", "verdict", "outcome",
    "on_fail", "reasons", "allowed", "quorum_met", "quorum_required",
}


def _match(actual: dict[str, Any], expected: dict[str, Any]) -> list[str]:
    unknown = sorted(set(expected) - _EXPECTED_KEYS)
    problems = [f"unknown expected key(s): {', '.join(unknown)}"] if unknown else []
    for key, want in expected.items():
        if key in _EXPECTED_KEYS and actual.get(key) != want:
            problems.append(f"{key}: expected {want!r}, got {actual.get(key)!r}")
    return problems


def load_manifest(manifest_path: Path | None = None) -> dict[str, Any]:
    path = manifest_path or (HERE / "manifest.json")
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256(data: bytes) -> str:
    # Hash the LF-normalized bytes: .gitattributes pins eol=lf, so a pin
    # must survive a Windows CRLF working copy and a Linux LF checkout.
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def verify_hashes(manifest: dict[str, Any]) -> list[CorpusResult]:
    """Check every manifest entry: file exists, hash pins it, id matches."""
    results: list[CorpusResult] = []
    seen: dict[str, str] = {}
    for split in ("public", "held_out"):
        for entry in manifest.get("splits", {}).get(split, {}).get("files", []):
            entry_id = str(entry.get("id") or "<missing id>")
            rel = str(entry.get("path") or "")
            path = HERE / rel
            problems: list[str] = []
            if entry_id in seen:
                problems.append(f"id {entry_id!r} already used in split {seen[entry_id]!r}")
            seen[entry_id] = split
            document: Optional[dict[str, Any]] = None
            if not path.is_file():
                problems.append(f"file missing: {rel}")
            else:
                raw = path.read_bytes()
                if _sha256(raw) != entry.get("sha256"):
                    problems.append(f"sha256 mismatch for {rel} (manifest is stale or file was edited)")
                try:
                    document = json.loads(raw.decode("utf-8"))
                except Exception as exc:  # noqa: BLE001
                    problems.append(f"unreadable JSON: {exc}")
            if document is not None and str(document.get("id") or "") != entry_id:
                problems.append(f"file id {document.get('id')!r} != manifest id {entry_id!r}")
            results.append(CorpusResult(
                entry_id, split, not problems, "; ".join(problems), None,
            ))
    return results


def run(split_filter: str = "all") -> list[CorpusResult]:
    manifest = load_manifest()
    hash_results = verify_hashes(manifest)
    by_key = {(r.entry_id, r.split): r for r in hash_results}
    results: list[CorpusResult] = []
    splits = ("public", "held_out") if split_filter == "all" else (split_filter,)
    for split in splits:
        for entry in manifest.get("splits", {}).get(split, {}).get("files", []):
            entry_id = str(entry.get("id") or "")
            path = HERE / str(entry.get("path") or "")
            hash_result = by_key.get((entry_id, split))
            problems: list[str] = []
            if hash_result is None or not hash_result.passed:
                problems.append(hash_result.detail if hash_result else "hash check missing")
            document: Optional[dict[str, Any]] = None
            if path.is_file():
                try:
                    document = json.loads(path.read_text(encoding="utf-8"))
                except Exception as exc:  # noqa: BLE001
                    problems.append(f"unreadable JSON: {exc}")
            actual: Optional[dict[str, Any]] = None
            if document is not None:
                if split == "public":
                    expected = document.get("expected")
                    if not isinstance(expected, dict):
                        problems.append("public entry has no expected decision object")
                    else:
                        actual = decide_trace(document.get("trace"))
                        problems += _match(actual, expected)
                else:
                    if document.get("expected") is not None or document.get("labels_withheld") is not True:
                        problems.append(
                            "held-out entry must carry labels_withheld=true and expected=null"
                        )
                    actual = decide_trace(document.get("trace"))
                    # Labels are withheld: only the normalization outcome is
                    # observable here, and it is reported, not asserted.
            ok = not problems
            detail = "; ".join(problems) if problems else (
                "labels withheld; hash pinned; normalization "
                f"{actual.get('normalization') if actual else '?'}"
                if split == "held_out" else "decision matches expected"
            )
            results.append(CorpusResult(entry_id, split, ok, detail, actual))
    return results


def build_manifest_document() -> dict[str, Any]:
    """Scan the split directories and pin every file (used by --update-manifest)."""
    def entries(split_dir: str) -> list[dict[str, Any]]:
        out = []
        for path in sorted((HERE / split_dir).glob("*.json")):
            raw = path.read_bytes()
            document = json.loads(raw.decode("utf-8"))
            out.append({
                "id": document["id"],
                "path": f"{split_dir}/{path.name}",
                "sha256": _sha256(raw),
            })
        return out

    return {
        "corpus": "lokahi-agent-trace-rulebook",
        "version": CORPUS_VERSION,
        "status": "public training/dev split + hash-pinned held-out split; labels withheld for held_out",
        "normalizer": "tools/lokahi_trace_ingest.py (normalize_event)",
        "policy": "signed fixture manifest from conformance/v1/runner.py build_manifest('signed')",
        "rulebook": "conformance/corpus/v1/run_corpus.py decide_trace(); documented in docs/CONFORMANCE.md",
        "splits": {
            "public": {
                "purpose": "training/dev: trace inputs with expected Lokahi decisions; tune against these",
                "reference_policy": "public files must not reference held-out ids or paths",
                "files": entries("public"),
            },
            "held_out": {
                "purpose": "evaluation only: trace inputs with labels withheld (expected=null); do not tune on these",
                "files": entries("held_out"),
            },
        },
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Lokahi agent-trace corpus runner")
    parser.add_argument("--split", choices=("all", "public", "held_out"), default="all")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--update-manifest", action="store_true",
                        help="rewrite manifest.json, re-pinning every split file by SHA-256")
    args = parser.parse_args(argv)

    if args.update_manifest:
        document = build_manifest_document()
        (HERE / "manifest.json").write_text(
            json.dumps(document, indent=2) + "\n", encoding="utf-8"
        )
        if not args.json:
            total = sum(len(v["files"]) for v in document["splits"].values())
            print(f"manifest.json rewritten: {total} files pinned")
        return 0

    results = run(args.split)
    passed = sum(1 for r in results if r.passed)
    public = [r for r in results if r.split == "public"]
    held = [r for r in results if r.split == "held_out"]
    if args.json:
        print(json.dumps({
            "corpus": "lokahi-agent-trace-rulebook",
            "corpus_version": CORPUS_VERSION,
            "passed": passed,
            "total": len(results),
            "public_passed": sum(1 for r in public if r.passed),
            "public_total": len(public),
            "held_out_total": len(held),
            "results": [r.to_dict() for r in results],
        }, indent=2))
    else:
        print(f"Lokahi AGENT-TRACE CORPUS {CORPUS_VERSION}")
        print("=" * 60)
        for r in results:
            mark = "PASS" if r.passed else "FAIL"
            if r.split == "held_out" and r.passed:
                mark = "HELD-OUT"
            line = f"[{mark}] {r.entry_id} ({r.split})"
            if r.detail:
                line += f"  ({r.detail})"
            print(line)
        print("")
        print(f"{passed}/{len(results)} entries passed "
              f"(public {sum(1 for r in public if r.passed)}/{len(public)}, "
              f"held_out {len(held)} hash-pinned, labels withheld)")
    return 0 if results and passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
