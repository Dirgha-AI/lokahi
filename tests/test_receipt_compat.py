"""Dirgha <-> Lokahi receipt compatibility (lokahi-M3-receipt-compat).

Two directions are proven here, each in both verifiers:

* Dirgha fixtures verify in Lokahi (`lokahi_receipt_compat`), and
* Lokahi envelopes verify under a *reference* verifier re-implemented in
  this file from Dirgha's own rules -- never by importing Dirgha, and never
  by calling the compat module under test (that would prove nothing).

Reference rules, by Dirgha file/line (worktrees at the fixture commits in
`tests/fixtures/receipt_compat/README.md`):

* RFC 8785 canonical JSON + SHA-256 + Ed25519 envelope:
  `src/safety/lokahi-crypto.ts:35-59,115-208` (sign/verify), fingerprint =
  SHA-256 of SPKI DER (`:86-91`).
* Trace entry hash / chain / head signature:
  `src/safety/lokahi-trace.ts:71-84,157-235`;
  `src/demo/offline-demo.mjs:122-136,151-226`.
* GPU receipt payload hash + invariants + signature:
  `src/gpu/receipt.ts:152-236,302-419`.
* Teleop report digest + signing:
  `src/safety/teleop-verifier.ts:534-548,622,846-860`.

Tamper symmetry: a flipped byte fails with the named check in BOTH the
Lokahi compat verifier and this reference verifier, in both directions.
"""
import base64
import copy
import hashlib
import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from lokahi_receipt_compat import (  # noqa: E402
    build_dirgha_envelope,
    public_pem_from_private,
    verify_dirgha_receipt,
)

FIXTURES = os.path.abspath(os.path.join(os.path.dirname(__file__), "fixtures", "receipt_compat"))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CLI = os.path.join(ROOT, "tools", "lokahi_receipt_compat.py")
TRACE = os.path.join(FIXTURES, "dirgha-trace-demo.json")
TRACE_PUB = os.path.join(FIXTURES, "dirgha-trace-demo.pub.pem")
GPU = os.path.join(FIXTURES, "dirgha-gpu-receipt.json")
GPU_PUB = os.path.join(FIXTURES, "dirgha-gpu-receipt.pub.pem")
TELEOP = os.path.join(FIXTURES, "dirgha-teleop-report.json")
TELEOP_PUB = os.path.join(FIXTURES, "dirgha-teleop-report.pub.pem")

EMIT_SEED_LABEL = b"lokahi M3 receipt-compat emit test key v1"
EMIT_SEED_HEX = hashlib.sha256(EMIT_SEED_LABEL).hexdigest()


def _load(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


def _pem(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return f.read()


@pytest.fixture(autouse=True)
def _needs_cryptography():
    pytest.importorskip("cryptography", reason="Ed25519 checks need the signatures extra")


# ---------------------------------------------------------------------------
# Reference Dirgha-rules verifier (independent re-implementation, above)
# ---------------------------------------------------------------------------

def _ref_jcs_number(v):
    if v == 0:  # covers -0.0: JS JSON.stringify(-0) is "0"
        return "0"
    if float(v).is_integer() and abs(v) < 1e21:
        return str(int(v))
    text = repr(float(v))
    if "e" in text or "E" in text:  # 1e-07 -> 1e-7 (JS), keep 1e+21 spelled 1e+21
        mantissa, exp = text.lower().split("e")
        sign = "+" if int(exp) >= 0 else "-"
        return f"{mantissa}e{sign}{abs(int(exp))}"
    return text


def ref_canonicalize(value) -> bytes:
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False).encode("utf-8")
    if isinstance(value, int):
        return str(value).encode()
    if isinstance(value, float):
        return _ref_jcs_number(value).encode()
    if isinstance(value, list):
        return b"[" + b",".join(ref_canonicalize(x) for x in value) + b"]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0])
        return b"{" + b",".join(
            json.dumps(k, ensure_ascii=False).encode() + b":" + ref_canonicalize(v) for k, v in items
        ) + b"}"
    raise TypeError(type(value))


def _ref_sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _ref_pubkey(pem: str):
    from cryptography.hazmat.primitives import serialization

    return serialization.load_pem_public_key(pem.encode())


def _ref_fingerprint(pub) -> str:
    from cryptography.hazmat.primitives import serialization

    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return _ref_sha256(der)


def _ref_verify_signature(document: dict, pem: str):
    """lokahi-crypto.ts:155-208. Returns (valid, reason)."""
    raw = document.get("signature")
    if not isinstance(raw, str) or not raw.startswith("ed25519:"):
        return False, "signature_format_invalid: expected 'ed25519:<base64>'"
    pub = _ref_pubkey(pem)
    claimed = document.get("signer_key_fingerprint")
    if isinstance(claimed, str) and claimed != _ref_fingerprint(pub):
        return False, "signer_fingerprint_mismatch"
    body = {k: v for k, v in document.items() if k != "signature"}
    from cryptography.exceptions import InvalidSignature

    try:
        pub.verify(base64.b64decode(raw[len("ed25519:"):]), ref_canonicalize(body))
    except InvalidSignature:
        return False, "ed25519_verification_failed"
    return True, None


def _ref_entry_hash(entry: dict) -> str:
    """lokahi-trace.ts:71-84 (ts omitted when absent, detail null default)."""
    body = {
        "seq": entry.get("seq"), "kind": entry.get("kind"), "subject": entry.get("subject"),
        "verdict": entry.get("verdict"), "reason": entry.get("reason"),
        "detail": entry.get("detail") if entry.get("detail") is not None else None,
        "prevHash": entry.get("prevHash"),
    }
    if entry.get("ts") is not None:
        body["ts"] = entry["ts"]
    return _ref_sha256(ref_canonicalize(body))


def ref_verify_trace(document: dict, pem: str):
    """lokahi-trace.ts:157-235. Returns (valid, reason)."""
    if document.get("schemaVersion") != "dirgha.lokahi-trace.v1":
        return False, f"unsupported_trace_schema:{document.get('schemaVersion')}"
    entries = document.get("entries") or []
    if not entries:
        return False, "trace_has_no_entries"
    prev = "GENESIS"
    for entry in entries:
        if entry.get("prevHash") != prev or entry.get("hash") != _ref_entry_hash(entry):
            return False, f"chain_broken_at_entry_{entry.get('seq')}"
        prev = entry["hash"]
    if document.get("entryCount") != len(entries) or document.get("chainHead") != entries[-1]["hash"]:
        return False, "chain_head_mismatch"
    ok, reason = _ref_verify_signature(document, pem)
    if not ok:
        return False, f"signature_invalid:{reason}"
    return True, None


_GPU_PAYLOAD_KEYS = ("schemaVersion", "receiptId", "jobId", "specDigest", "providerId",
                     "offerId", "benchmarkDigest", "startedAt", "endedAt", "outcome")


def _ref_gpu_payload(doc: dict) -> dict:
    """receipt.ts:152-181 payloadOf."""
    payload = {k: doc.get(k) for k in _GPU_PAYLOAD_KEYS}
    payload["metering"] = {k: doc["metering"].get(k) for k in ("unit", "gpuSeconds", "billableGpuSeconds", "tokensProcessed")}
    payload["cost"] = {k: doc["cost"].get(k) for k in ("currency", "quotedUsd", "actualUsd")}
    payload["completion"] = {
        "completedUnits": list(doc["completion"].get("completedUnits") or []),
        "lostUnits": list(doc["completion"].get("lostUnits") or []),
        "partial": doc["completion"].get("partial"),
    }
    return payload


def ref_verify_gpu(document: dict, pem):
    """receipt.ts:302-419, signature part only where pem is given."""
    if document.get("schemaVersion") != "dirgha.gpu-receipt.v1":
        return False, f"receipt_schema_unsupported:{document.get('schemaVersion')}"
    if _ref_sha256(ref_canonicalize(_ref_gpu_payload(document))) != document.get("hash"):
        return False, "hash_mismatch"
    if isinstance(document.get("signature"), str):
        if pem is None:
            return False, "public_key_required"
        ok, reason = _ref_verify_signature(document, pem)
        if not ok:
            return False, f"signature_invalid:{reason}"
    return True, None


def ref_verify_teleop_report(document: dict, pem: str):
    """teleop-verifier.ts:534-548 buildReport digest + signManifest rules."""
    core = {k: v for k, v in document.items()
            if k not in ("signature", "signature_algorithm", "signer_key_fingerprint")}
    core = dict(core)
    core["digests"] = {k: v for k, v in core["digests"].items() if k != "reportSha256"}
    if _ref_sha256(ref_canonicalize(core)) != document["digests"].get("reportSha256"):
        return False, "report_sha256_mismatch"
    ok, reason = _ref_verify_signature(document, pem)
    if not ok:
        return False, f"signature_invalid:{reason}"
    return True, None


def _check(report, name):
    return next(c for c in report.checks if c["check"] == name)


def _rechain_trace(document):
    """Recompute a trace chain with the reference hash (test tamper helper)."""
    prev = "GENESIS"
    for entry in document["entries"]:
        entry["prevHash"] = prev
        entry["hash"] = _ref_entry_hash(entry)
        prev = entry["hash"]
    document["chainHead"] = prev
    document["entryCount"] = len(document["entries"])
    return document


# ---------------------------------------------------------------------------
# Dirgha fixtures -> Lokahi verifier (+ reference agrees on the real fixture)
# ---------------------------------------------------------------------------

def test_dirgha_demo_trace_fixture_verifies_in_lokahi():
    doc = _load("dirgha-trace-demo.json")
    report = verify_dirgha_receipt(doc, public_key=_pem("dirgha-trace-demo.pub.pem"))
    assert report.status == "verified" and report.ok
    assert _check(report, "chain")["passed"] is True
    assert _check(report, "chain_head")["passed"] is True
    assert _check(report, "signature")["passed"] is True
    assert report.entry_count == 4
    assert report.chain_head == doc["chainHead"]
    # The known Dirgha-side digest of this exact fixture (docs/demo.md).
    assert _ref_sha256(ref_canonicalize(doc)) == \
        "84f4b28780570302e85e7a97e806a186369f4517d30402d21f8f63cc96ec5d92"
    # Dirgha's verifier does not assert seq contiguity; that gap is named.
    assert "seq_contiguity" in report.not_checked


def test_reference_verifier_agrees_on_the_real_dirgha_fixture():
    doc = _load("dirgha-trace-demo.json")
    assert ref_verify_trace(doc, _pem("dirgha-trace-demo.pub.pem")) == (True, None)


def test_gpu_receipt_fixture_verifies_in_both_verifiers():
    doc = _load("dirgha-gpu-receipt.json")
    report = verify_dirgha_receipt(doc, public_key=_pem("dirgha-gpu-receipt.pub.pem"))
    assert report.status == "verified" and report.ok
    assert _check(report, "hash")["passed"] is True
    assert _check(report, "invariants")["passed"] is True
    assert _check(report, "signature")["passed"] is True
    assert ref_verify_gpu(doc, _pem("dirgha-gpu-receipt.pub.pem")) == (True, None)


def test_teleop_report_fixture_integrity_verifies_but_bundle_is_not_checked():
    doc = _load("dirgha-teleop-report.json")
    report = verify_dirgha_receipt(doc, public_key=_pem("dirgha-teleop-report.pub.pem"))
    assert _check(report, "report_sha256")["passed"] is True
    assert _check(report, "signature")["passed"] is True
    # A report alone cannot prove the bundle: insufficient provenance,
    # exactly the outcome Dirgha itself returns without signed evidence.
    assert report.status == "insufficient_provenance" and not report.ok
    for name in ("telemetry_chain", "telemetry_digest", "video_digest",
                 "capture_manifest_signature", "mode_consistency", "probe",
                 "verdict_rederivation"):
        assert name in report.not_checked, name
    assert ref_verify_teleop_report(doc, _pem("dirgha-teleop-report.pub.pem")) == (True, None)


# ---------------------------------------------------------------------------
# Tamper symmetry, Dirgha -> Lokahi
# ---------------------------------------------------------------------------

def test_trace_tamper_without_rehash_fails_both_verifiers_at_the_chain():
    doc = _load("dirgha-trace-demo.json")
    doc["entries"][3]["verdict"] = "ALLOW"  # was REFUSE, bytes flipped, no rehash
    pem = _pem("dirgha-trace-demo.pub.pem")
    report = verify_dirgha_receipt(doc, public_key=pem)
    assert report.status == "failed"
    assert _check(report, "chain")["passed"] is False
    assert _check(report, "chain")["detail"] == "chain_broken_at_entry_4"
    assert report.reason == "chain_broken_at_entry_4"
    assert ref_verify_trace(doc, pem) == (False, "chain_broken_at_entry_4")


def test_trace_tamper_with_full_rehash_fails_both_verifiers_at_the_signature():
    doc = _rechain_trace(copy.deepcopy(_load("dirgha-trace-demo.json")))
    doc["entries"][3]["verdict"] = "ALLOW"
    doc = _rechain_trace(doc)
    pem = _pem("dirgha-trace-demo.pub.pem")
    report = verify_dirgha_receipt(doc, public_key=pem)
    assert report.status == "failed"
    assert _check(report, "chain")["passed"] is True
    assert _check(report, "signature")["passed"] is False
    assert _check(report, "signature")["detail"] == "signature_invalid:ed25519_verification_failed"
    assert ref_verify_trace(doc, pem) == (False, "signature_invalid:ed25519_verification_failed")


def test_gpu_tamper_without_rehash_fails_both_at_hash():
    doc = _load("dirgha-gpu-receipt.json")
    doc["cost"]["actualUsd"] = 0.80
    pem = _pem("dirgha-gpu-receipt.pub.pem")
    report = verify_dirgha_receipt(doc, public_key=pem)
    assert report.status == "failed"
    assert _check(report, "hash")["detail"] == "hash_mismatch"
    assert ref_verify_gpu(doc, pem) == (False, "hash_mismatch")


def test_gpu_tamper_with_rehash_fails_both_at_signature():
    doc = _load("dirgha-gpu-receipt.json")
    doc["cost"]["actualUsd"] = 0.80
    doc["hash"] = _ref_sha256(ref_canonicalize(_ref_gpu_payload(doc)))
    pem = _pem("dirgha-gpu-receipt.pub.pem")
    report = verify_dirgha_receipt(doc, public_key=pem)
    assert report.status == "failed"
    assert _check(report, "signature")["passed"] is False
    assert ref_verify_gpu(doc, pem) == (False, "signature_invalid:ed25519_verification_failed")


def test_teleop_tamper_fails_both_at_report_sha256():
    doc = _load("dirgha-teleop-report.json")
    doc["verdict"] = "teleoperated"  # was autonomous
    pem = _pem("dirgha-teleop-report.pub.pem")
    report = verify_dirgha_receipt(doc, public_key=pem)
    assert report.status == "failed"
    assert _check(report, "report_sha256")["detail"] == "report_sha256_mismatch"
    assert ref_verify_teleop_report(doc, pem) == (False, "report_sha256_mismatch")


# ---------------------------------------------------------------------------
# notChecked honesty
# ---------------------------------------------------------------------------

def test_trace_without_public_key_is_insufficient_never_a_silent_pass():
    doc = _load("dirgha-trace-demo.json")
    report = verify_dirgha_receipt(doc)  # no key supplied
    assert report.status == "insufficient_provenance" and not report.ok
    assert _check(report, "signature")["passed"] is None
    assert "signature" in report.not_checked
    assert _check(report, "chain")["passed"] is True  # checked things still ran


def test_unsigned_gpu_receipt_is_hash_only_and_says_so():
    # Dirgha's GPU verifier accepts an unsigned receipt (receipt.ts:389-392);
    # Lokahi mirrors that validity but keeps the signature visible as
    # notChecked instead of recording a pass.
    doc = _load("dirgha-gpu-receipt.json")
    for field in ("signature", "signature_algorithm", "signer_key_fingerprint"):
        doc.pop(field)
    report = verify_dirgha_receipt(doc)
    assert report.status == "verified"
    assert _check(report, "signature")["passed"] is None
    assert "signature" in report.not_checked


def test_signed_gpu_receipt_without_public_key_is_insufficient():
    doc = _load("dirgha-gpu-receipt.json")
    report = verify_dirgha_receipt(doc)
    assert report.status == "insufficient_provenance"
    assert _check(report, "signature")["passed"] is None
    assert _check(report, "signature")["detail"] == "public_key_not_supplied"


def test_unknown_schema_fails_closed_with_a_named_reason():
    report = verify_dirgha_receipt({"schemaVersion": "dirgha.unknown.v9"})
    assert report.status == "failed"
    assert _check(report, "schema")["passed"] is False
    assert report.reason.startswith("unsupported_trace_schema:")


def test_wrong_public_key_fails_at_the_signature_not_the_chain():
    doc = _load("dirgha-trace-demo.json")
    report = verify_dirgha_receipt(doc, public_key=_pem("dirgha-gpu-receipt.pub.pem"))
    assert report.status == "failed"
    assert _check(report, "chain")["passed"] is True
    assert _check(report, "signature")["passed"] is False


# ---------------------------------------------------------------------------
# Lokahi -> Dirgha: emit an envelope the Dirgha-rules verifier accepts
# ---------------------------------------------------------------------------

def _lokahi_decisions():
    return [
        {"seq": 0, "ts": 1800000000, "node": "compat-node-01", "tool": "read_meter",
         "requester": "agent:one", "verdict": "compliant", "reasons": ["within_manifest"],
         "quorum_required": 0, "quorum_met": 0, "prev": "0" * 64, "hash": "ab" * 32},
        {"seq": 1, "ts": 1800000060, "node": "compat-node-01", "tool": "cutoff_water_valve",
         "requester": "agent:one", "verdict": "forbidden", "reasons": ["forbidden_target"],
         "quorum_required": 0, "quorum_met": 0, "prev": "ab" * 32, "hash": "cd" * 32},
        {"kind": "event", "verdict": "escalate", "reasons": ["insufficient_disjoint_consent"],
         "node": "compat-node-01", "ts": 1800000120},
    ]


def test_emitted_envelope_verifies_in_lokahi_and_in_reference_dirgha_verifier():
    envelope = build_dirgha_envelope(
        _lokahi_decisions(), EMIT_SEED_HEX, trace_id="compat-test-1", workspace="compat-node-01"
    )
    assert envelope["schemaVersion"] == "dirgha.lokahi-trace.v1"
    assert envelope["entryCount"] == 3
    assert [e["verdict"] for e in envelope["entries"]] == ["ALLOW", "REFUSE", "ESCALATE"]
    assert [e["seq"] for e in envelope["entries"]] == [1, 2, 3]
    assert envelope["entries"][0]["prevHash"] == "GENESIS"
    assert envelope["entries"][2]["kind"] == "note"  # Lokahi "event" -> Dirgha "note"
    # Original Lokahi semantics preserved losslessly in detail.
    assert envelope["entries"][1]["detail"]["lokahi_verdict"] == "forbidden"
    assert envelope["entries"][1]["detail"]["lokahi_hash"] == "cd" * 32
    assert envelope["entries"][0]["ts"] == "2027-01-15T08:00:00.000Z"

    pem = public_pem_from_private(EMIT_SEED_HEX)
    report = verify_dirgha_receipt(envelope, public_key=pem)
    assert report.status == "verified" and report.ok
    assert ref_verify_trace(envelope, pem) == (True, None)


def test_emitted_envelope_tamper_fails_both_verifiers():
    envelope = build_dirgha_envelope(_lokahi_decisions(), EMIT_SEED_HEX, trace_id="compat-test-2")
    pem = public_pem_from_private(EMIT_SEED_HEX)

    edited = copy.deepcopy(envelope)
    edited["entries"][0]["verdict"] = "REFUSE"
    assert verify_dirgha_receipt(edited, public_key=pem).reason == "chain_broken_at_entry_1"
    assert ref_verify_trace(edited, pem) == (False, "chain_broken_at_entry_1")

    rehashed = _rechain_trace(copy.deepcopy(edited))
    report = verify_dirgha_receipt(rehashed, public_key=pem)
    assert report.status == "failed"
    assert _check(report, "signature")["detail"] == "signature_invalid:ed25519_verification_failed"
    assert ref_verify_trace(rehashed, pem) == (False, "signature_invalid:ed25519_verification_failed")


def test_emit_refuses_an_unmapped_verdict_instead_of_guessing():
    with pytest.raises(ValueError, match="unmapped Lokahi verdict"):
        build_dirgha_envelope([{"verdict": "maybe"}], EMIT_SEED_HEX)


def test_emit_refuses_an_empty_envelope():
    with pytest.raises(ValueError, match="empty envelope"):
        build_dirgha_envelope([], EMIT_SEED_HEX)


# ---------------------------------------------------------------------------
# CLI end-to-end (the commands documented in docs/receipt-compat.md)
# ---------------------------------------------------------------------------

def _run_cli(*args):
    return subprocess.run(
        [sys.executable, CLI, *args], capture_output=True, text=True, timeout=60,
    )


def test_cli_verify_trace_fixture_and_tamper_exit_codes():
    ok = _run_cli("verify", "--format", "dirgha-receipt", TRACE, "--pubkey", TRACE_PUB)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "RECEIPT VERIFIED" in ok.stdout
    assert "notChecked: seq_contiguity" in ok.stdout

    no_key = _run_cli("verify", "--format", "dirgha-receipt", TRACE)
    assert no_key.returncode == 2, no_key.stdout + no_key.stderr  # inconclusive
    assert "INSUFFICIENT PROVENANCE" in no_key.stdout
    assert "signature" in no_key.stdout  # named as not checked, not passed


def test_cli_emit_then_verify_roundtrip(tmp_path):
    decisions = tmp_path / "verdicts.json"
    decisions.write_text(json.dumps(_lokahi_decisions()), encoding="utf-8")
    key = tmp_path / "emit.key"
    key.write_text(EMIT_SEED_HEX + "\n", encoding="utf-8")
    out = tmp_path / "envelope.json"
    pub = tmp_path / "envelope.pub.pem"

    emit = _run_cli(
        "emit", "--format", "dirgha-envelope", "--input", str(decisions),
        "--key", str(key), "--out", str(out), "--pubkey-out", str(pub),
        "--trace-id", "cli-compat-1",
    )
    assert emit.returncode == 0, emit.stdout + emit.stderr

    verify = _run_cli(
        "verify", "--format", "dirgha-receipt", str(out), "--pubkey", str(pub), "--json",
    )
    assert verify.returncode == 0, verify.stdout + verify.stderr
    payload = json.loads(verify.stdout)
    assert payload["status"] == "verified" and payload["ok"] is True
    assert payload["schemaVersion"] == "dirgha.lokahi-trace.v1"
    assert payload["notChecked"] == ["seq_contiguity"]

    envelope = json.loads(out.read_text(encoding="utf-8"))
    assert ref_verify_trace(envelope, pub.read_text(encoding="utf-8")) == (True, None)

    envelope["entries"][1]["verdict"] = "ALLOW"
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(envelope), encoding="utf-8")
    bad = _run_cli("verify", "--format", "dirgha-receipt", str(tampered), "--pubkey", str(pub))
    assert bad.returncode == 1, bad.stdout + bad.stderr
    assert "chain_broken_at_entry_2" in bad.stdout
