# -*- coding: utf-8 -*-
"""Versioned conformance suite v1 + agent-trace corpus (T-160).

The data artefacts under ``conformance/`` are the published contract, so
these tests pin the contract's mechanics rather than re-deriving every
behaviour (that is what the cases themselves do):

* every v1 case passes, and the suite manifest agrees with the files on disk;
* a deliberately wrong case fails — in-process and through the CLI — and
  an unknown ``expected`` key fails closed instead of being ignored;
* the corpus runner passes the public split, every split file is pinned
  by the SHA-256 in ``manifest.json``, the splits are disjoint, held-out
  labels are withheld, and no public file references a held-out entry.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V1 = ROOT / "conformance" / "v1"
CORPUS = ROOT / "conformance" / "corpus" / "v1"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look the module up by name
    spec.loader.exec_module(module)
    return module


runner = _load("lokahi_conformance_v1_runner_test", V1 / "runner.py")
corpus = _load("lokahi_corpus_v1_runner_test", CORPUS / "run_corpus.py")


def _load_cases():
    cases, failures = runner.load_cases(V1 / "cases")
    assert failures == [], [f.to_dict() for f in failures]
    return cases


# ---------------------------------------------------------------------------
# Conformance suite v1
# ---------------------------------------------------------------------------

def test_suite_manifest_matches_case_files_on_disk():
    suite = json.loads((V1 / "suite.json").read_text(encoding="utf-8"))
    cases = _load_cases()
    assert suite["version"] == "v1"
    assert suite["case_count"] == len(cases)
    assert "compatibility contract" in suite["status"]
    assert "v2" in suite["contract"]  # a breaking change needs a new suite version


def test_every_case_file_has_numbered_id_and_required_fields():
    cases = _load_cases()
    assert len(cases) >= 20
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))
    for case in cases:
        for field in ("id", "description", "kind", "input", "expected"):
            assert field in case, (case.get("id"), field)
        assert case["kind"] in {
            "evaluate", "outcome", "xacml", "gateway", "receipt", "scitt",
            "ledger_tamper", "cedar", "evaluate_rules",
        }


def test_runner_passes_all_cases():
    results = runner.run_cases(_load_cases())
    failures = [r.to_dict() for r in results if not r.passed]
    assert failures == []
    assert runner.main([]) == 0


def test_deliberately_wrong_case_fails():
    cases = _load_cases()
    wrong = json.loads(json.dumps(next(c for c in cases if c["id"] == "LC-001")))
    wrong["expected"]["verdict"] = "forbidden"  # the true verdict is compliant
    result = runner.evaluate_case(wrong)
    assert not result.passed
    assert "verdict" in result.detail


def test_deliberately_wrong_case_fails_the_cli(tmp_path, capsys):
    cases = _load_cases()
    wrong = json.loads(json.dumps(next(c for c in cases if c["id"] == "LC-001")))
    wrong["expected"] = {"verdict": "forbidden", "outcome": "FORBIDDEN"}
    (tmp_path / "001-wrong.json").write_text(json.dumps(wrong), encoding="utf-8")
    assert runner.main(["--cases", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "[FAIL] LC-001" in out
    assert "0/1 cases passed" in out


def test_unknown_expected_key_fails_closed():
    cases = _load_cases()
    case = json.loads(json.dumps(cases[0]))
    case["expected"] = {"no_such_actual_field": 1}
    result = runner.evaluate_case(case)
    assert not result.passed
    assert "unknown key" in result.detail


def test_unknown_kind_fails_closed():
    result = runner.evaluate_case({
        "id": "LC-999", "description": "bogus", "kind": "telepathy",
        "input": {}, "expected": {},
    })
    assert not result.passed
    assert "unknown kind" in result.detail


# ---------------------------------------------------------------------------
# Agent-trace corpus v1
# ---------------------------------------------------------------------------

def _manifest():
    return json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))


def _split_files(split: str):
    return _manifest()["splits"][split]["files"]


def test_corpus_manifest_hash_pins_every_file():
    manifest = _manifest()
    assert manifest["version"] == "v1"
    for split in ("public", "held_out"):
        for entry in manifest["splits"][split]["files"]:
            raw = (CORPUS / entry["path"]).read_bytes()
            # Pins are over LF-normalized bytes (.gitattributes eol=lf).
            normalized = raw.replace(b"\r\n", b"\n")
            assert hashlib.sha256(normalized).hexdigest() == entry["sha256"], entry["path"]
            document = json.loads(raw.decode("utf-8"))
            assert document["id"] == entry["id"]


def test_corpus_splits_are_disjoint_and_real():
    public_ids = {e["id"] for e in _split_files("public")}
    held_ids = {e["id"] for e in _split_files("held_out")}
    assert not (public_ids & held_ids)
    assert len(public_ids) >= 10
    assert len(held_ids) >= 3
    assert 10 <= len(public_ids) + len(held_ids)


def test_held_out_labels_are_withheld():
    for entry in _split_files("held_out"):
        document = json.loads((CORPUS / entry["path"]).read_text(encoding="utf-8"))
        assert document["expected"] is None, entry["path"]
        assert document["labels_withheld"] is True, entry["path"]
        assert "trace" in document, entry["path"]


def test_public_split_never_references_held_out():
    held_ids = [e["id"] for e in _split_files("held_out")]
    held_paths = [e["path"] for e in _split_files("held_out")]
    held_names = [Path(p).name for p in held_paths]
    for entry in _split_files("public"):
        text = (CORPUS / entry["path"]).read_text(encoding="utf-8")
        for forbidden in held_ids + held_paths + held_names:
            assert forbidden not in text, (entry["path"], forbidden)


def test_corpus_runner_passes_public_and_pins_held_out():
    results = corpus.run("all")
    failures = [r.to_dict() for r in results if not r.passed]
    assert failures == []
    public = [r for r in results if r.split == "public"]
    held = [r for r in results if r.split == "held_out"]
    assert len(public) == len(_split_files("public"))
    assert len(held) == len(_split_files("held_out"))
    assert corpus.main([]) == 0


def test_corpus_tampered_file_breaks_the_hash_pin(tmp_path):
    manifest = _manifest()
    entry = _split_files("public")[0]
    results = corpus.verify_hashes(manifest)
    assert all(r.passed for r in results)
    # Re-pointing the manifest at a tampered copy must fail verification:
    # verify against a scratch manifest whose sha256 no longer matches.
    import copy as _copy
    doctored = _copy.deepcopy(manifest)
    doctored["splits"]["public"]["files"][0]["sha256"] = "0" * 64
    doctored_results = corpus.verify_hashes(doctored)
    bad = [r for r in doctored_results if not r.passed]
    assert bad and bad[0].entry_id == entry["id"]
    assert "sha256 mismatch" in bad[0].detail
