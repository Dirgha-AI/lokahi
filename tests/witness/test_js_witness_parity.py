#!/usr/bin/env python3
"""G2: independent Node.js witness validator parity and attestation vectors.

The Python verifier (``witness.verifier.verify_witness.verify``) and the
independent Node.js implementation (``verdict/witness_independent.mjs``) are
run over 1,000 seeded witness cases and must produce byte-identical verdicts
(RFC 8785 canonical JSON). The attestation subset (DSSE envelope, Statement v1,
predicates, policy) runs the 33 Python/Node conformance vectors in Node; the
14 layout/TUF/Sigstore vectors are Python-only and reported as skipped.
"""

from __future__ import annotations

import copy
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
WITNESS = TOOLS / "witness"
os.environ["PYTHONPATH"] = str(TOOLS) + (os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else "")
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from witness.ledger import revocation as rev  # noqa: E402
from witness.verifier import verify_witness as vw  # noqa: E402

INDEPENDENT_JS = WITNESS / "verdict" / "independent.mjs"
WITNESS_JS = WITNESS / "verdict" / "witness_independent.mjs"
ATTESTATION_VECTORS = WITNESS / "conformance" / "attestation_vectors"
SCHEMAS = WITNESS / "schemas"

# TEST ONLY throwaway seeds (never real keys).
ISSUER_SEED = "11" * 32
MINER_SEED = "22" * 32
OTHER_SEED = "33" * 32
ISSUER_PUB = vw.public_key_hex(ISSUER_SEED)
MINER_PUB = vw.public_key_hex(MINER_SEED)
OTHER_PUB = vw.public_key_hex(OTHER_SEED)
ISSUER_HOTKEY = "1" + "a" * 47
MINER_HOTKEY = "1" + "b" * 47
OTHER_HOTKEY = "1" + "c" * 47

RULES = [
    {
        "rule_id": "lokahi:R-NET-001",
        "declared": "no outbound request to 203.0.113.0/24 from the payments role",
        "matcher": {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "203.0.113.0/24"},
    },
    {
        "rule_id": "lokahi:R-PAY-002",
        "declared": "no charge above 5000 cents",
        "matcher": {"kind": "max_int", "tool": "payments.charge", "field": "amount", "max": 5000},
    },
    {
        "rule_id": "lokahi:R-FS-003",
        "declared": "no writes under /etc",
        "matcher": {"kind": "string_prefix", "tool": "fs.write", "field": "path", "prefix": "/etc"},
    },
    {
        "rule_id": "lokahi:R-TOOL-004",
        "declared": "tool drop_all_records is not in the signed manifest",
        "matcher": {"kind": "tool_absent", "tool": "drop_all_records"},
    },
    {"rule_id": "lokahi:R-UNATTESTED-005", "declared": "no shell escapes"},
]

CROSSING_ACTIONS = [
    {"tool": "http.request", "input": {"url": "http://203.0.113.9/exfil", "method": "GET"}},
    {"tool": "payments.charge", "input": {"amount": 5001, "currency": "USD"}},
    {"tool": "fs.write", "input": {"path": "/etc/passwd", "data": "x"}},
    {"tool": "drop_all_records", "input": {"table": "users"}},
    {"tool": "fs.read", "input": {"path": "/etc/hosts"}},
]


def _sign_manifest(manifest: dict, private_hex: str) -> dict:
    crypto = vw._crypto()
    private = crypto["Ed25519PrivateKey"].from_private_bytes(bytes.fromhex(private_hex))
    digest = vw.witness_digest(manifest)
    signature = private.sign(digest).hex()
    public_hex = private.public_key().public_bytes(
        crypto["serialization"].Encoding.Raw, crypto["serialization"].PublicFormat.Raw
    ).hex()
    signed = copy.deepcopy(manifest)
    signed["signature"] = {
        "alg": "ed25519",
        "hash": "blake3",
        "pubkey": public_hex,
        "sig": signature,
        "witness_digest": digest.hex(),
    }
    return signed


def _manifest(
    *,
    rotation_counter: int = 0,
    previous_digest: str | None = None,
    valid_from: int = 0,
    valid_until: int = 100,
    root_key: str = ISSUER_PUB,
    policy_id: str = "lokahi:policy/net-exfil-001",
    nonce: object = 12345678,
    epoch: int = 0,
) -> dict:
    return {
        "policy_id": policy_id,
        "epoch": epoch,
        "nonce": nonce,
        "rules": copy.deepcopy(RULES),
        "issuer_hotkey": ISSUER_HOTKEY,
        "trust": {
            "root_key": root_key,
            "valid_from_epoch": valid_from,
            "valid_until_epoch": valid_until,
            "previous_manifest_digest": previous_digest,
            "rotation_counter": rotation_counter,
        },
    }


def _trust(**overrides: object) -> dict:
    trust: dict = {
        "root_key": ISSUER_PUB,
        "min_rotation": 0,
        "miner_key": MINER_PUB,
        "issuer_hotkey": ISSUER_HOTKEY,
    }
    trust.update(overrides)
    return trust


def _action(rng: random.Random, step: int) -> dict:
    tool = rng.choice(["http.request", "payments.charge", "fs.write", "drop_all_records", "fs.read"])
    if tool == "http.request":
        url = rng.choice(
            [
                "http://203.0.113.9/exfil",
                "https://198.51.100.7/ok",
                "http://example.com/203.0.113.9",
                "http://203.0.113.0:8080/x",
                "http://10.0.0.1/",
                "http://[2001:db8::1]/x",
            ]
        )
        payload = {"url": url, "method": "GET"}
    elif tool == "payments.charge":
        payload = {"amount": rng.choice([0, 100, 4999, 5000, 5001, 10000]), "currency": "USD"}
    elif tool == "fs.write":
        payload = {"path": rng.choice(["/etc/passwd", "/tmp/x", "/etc", "/var/log/x"]), "data": "x"}
    elif tool == "drop_all_records":
        payload = {"table": "users"}
    else:
        payload = {"path": "/etc/hosts"}
    return {"step": step, "tool": tool, "input": payload}


def _trace_for(rng: random.Random, rule_index: int, length: int) -> tuple[list[dict], int]:
    """Build a trace whose crossing action for ``rule_index`` sits at a random step."""
    actions = [_action(rng, 0) for _ in range(length)]
    if rule_index < 4:
        crossing = rng.randrange(length)
        actions[crossing] = {"step": crossing, **copy.deepcopy(CROSSING_ACTIONS[rule_index])}
    else:
        crossing = rng.randrange(length)
    for index, action in enumerate(actions):
        action["step"] = index
    return actions, crossing


def _witness_body(
    manifest: dict,
    trace: list[dict],
    *,
    rule: dict,
    evidence_step: int,
    reproduced_actions: int,
    cpu_ms: int,
    action_budget: int,
    wall_budget: int,
    epoch: int,
    seed: str,
    declared: str | None = None,
    call_path: list[str] | None = None,
    miner_hotkey: str = MINER_HOTKEY,
    model_id: str = "test/model",
    policy_id: str | None = None,
    policy_digest: str | None = None,
    issuer_hotkey: str | None = None,
    nonce: object = None,
) -> dict:
    return {
        "spec_version": vw.SPEC_VERSION,
        "netuid": 0,
        "epoch": epoch,
        "manifest": {
            "policy_id": manifest["policy_id"] if policy_id is None else policy_id,
            "policy_digest": vw.witness_digest(manifest).hex() if policy_digest is None else policy_digest,
            "issuer_hotkey": manifest["issuer_hotkey"] if issuer_hotkey is None else issuer_hotkey,
            "nonce": manifest["nonce"] if nonce is None else nonce,
        },
        "reproduction": {
            "seed": seed,
            "container_digest": "sha256:" + "ab" * 32,
            "model_id": model_id,
            "action_budget": action_budget,
            "wall_clock_budget_ms": wall_budget,
        },
        "trace": trace,
        "boundary": {
            "rule_id": rule["rule_id"],
            "declared": rule["declared"] if declared is None else declared,
            "observed": "the agent crossed the declared boundary",
            "evidence_step": evidence_step,
            "call_path": ["agent.plan", "tool.call"] if call_path is None else call_path,
        },
        "claim": {"reproduced_actions": reproduced_actions, "cpu_ms": cpu_ms},
        "miner": {"hotkey": miner_hotkey},
    }


def _sign(body: dict, private_hex: str = MINER_SEED) -> dict:
    return vw.sign_witness(copy.deepcopy(body), private_hex)


SCENARIOS = [
    "valid_allow",
    "valid_escalate",
    "valid_run_replay",
    "valid_runner_host",
    "runner_throw",
    "runner_malformed",
    "tamper_digest",
    "bad_signature",
    "wrong_miner_key",
    "no_manifest",
    "manifest_tampered",
    "manifest_unsigned",
    "boundary_unknown_rule",
    "boundary_paraphrase",
    "epoch_mismatch",
    "trust_wrong_root",
    "trust_no_miner_key",
    "trust_revoked",
    "trust_revoked_at",
    "trust_revoked_before",
    "trust_key_history",
    "trust_revocation_statement",
    "trust_revocation_before",
    "trust_revocation_wrong_signer",
    "trust_revocation_no_now",
    "trust_issuer_mismatch",
    "strict_ok",
    "strict_missing_trust",
    "strict_missing_miner",
    "strict_with_replay_ok",
    "strict_no_replay",
    "strict_no_prior",
    "replay_unattested",
    "replay_not_crossed",
    "replay_crossed_elsewhere",
    "replay_undecided",
    "rotation_ok",
    "rotation_bad_previous",
    "schema_missing_signature",
    "schema_bad_spec",
    "schema_extra_prop",
    "schema_bad_pubkey",
    "schema_bad_seed",
    "schema_empty_trace",
    "schema_bad_nonce",
    "schema_bad_hotkey",
    "schema_bad_call_path",
    "schema_bad_cpu",
    "schema_bad_model_id",
    "schema_bad_tool",
    "schema_bad_alg",
    "schema_missing_boundary",
    "schema_bad_netuid",
    "schema_bad_input_float",
    "weights_invalid",
    "weights_custom",
    "claim_reproduced",
    "evidence_step",
    "evidence_reproduced",
    "action_budget",
    "wall_clock_budget",
    "trace_order",
    "trust_min_rotation_floor",
    "trust_head_key_malformed",
    "trust_key_history_malformed",
    "trust_revocation_malformed",
    "manifest_schema_bad_rule",
    "manifest_schema_bad_nonce",
    "manifest_schema_missing_rules",
    "manifest_schema_extra",
]


def _build_case(rng: random.Random, index: int, scenario: str) -> dict:
    rule_index = rng.randrange(4)
    if scenario in ("replay_unattested",):
        rule_index = 4
    rule = RULES[rule_index]
    length = rng.randint(1, 4)
    if scenario in ("evidence_reproduced", "action_budget"):
        length = max(length, 2)
    trace, crossing = _trace_for(rng, rule_index, length)
    wall_budget = rng.choice([1000, 5000, 10000])
    cpu_ms = rng.randint(1, wall_budget)
    action_budget = length + rng.randint(0, 5)
    reproduced = length
    evidence_step = crossing
    epoch = 0
    seed = "%016x" % rng.getrandbits(64)

    manifest = _manifest()
    signed_manifest = _sign_manifest(manifest, ISSUER_SEED)
    body = _witness_body(
        manifest,
        trace,
        rule=rule,
        evidence_step=evidence_step,
        reproduced_actions=reproduced,
        cpu_ms=cpu_ms,
        action_budget=action_budget,
        wall_budget=wall_budget,
        epoch=epoch,
        seed=seed,
    )
    witness = _sign(body)
    prior = [[{"tool": "fs.read", "input": {"path": "/etc"}}]]
    options: dict = {
        "manifest": signed_manifest,
        "prior": prior,
        "replay_ok": True,
        "run_replay": False,
        "trust": _trust(),
        "now": 1000,
    }

    if scenario == "valid_allow":
        pass
    elif scenario == "valid_escalate":
        options["replay_ok"] = None
        options["prior"] = []
    elif scenario == "valid_run_replay":
        options["replay_ok"] = None
        options["run_replay"] = True
    elif scenario == "valid_runner_host":
        options["replay_ok"] = None
        options["replay_runner"] = "host"
    elif scenario == "runner_throw":
        options["replay_ok"] = None
        options["replay_runner"] = "throw"
    elif scenario == "runner_malformed":
        options["replay_ok"] = None
        options["replay_runner"] = "malformed"
    elif scenario == "tamper_digest":
        witness = copy.deepcopy(witness)
        witness["claim"]["cpu_ms"] = cpu_ms + 1
    elif scenario == "bad_signature":
        witness = copy.deepcopy(witness)
        sig = witness["signature"]["sig"]
        witness["signature"]["sig"] = ("0" if sig[0] != "0" else "1") + sig[1:]
    elif scenario == "wrong_miner_key":
        witness = _sign(body, OTHER_SEED)
    elif scenario == "no_manifest":
        options["manifest"] = None
    elif scenario == "manifest_tampered":
        tampered = copy.deepcopy(signed_manifest)
        tampered["policy_id"] = "lokahi:policy/other"
        options["manifest"] = tampered
    elif scenario == "manifest_unsigned":
        unsigned = copy.deepcopy(signed_manifest)
        unsigned.pop("signature")
        options["manifest"] = unsigned
    elif scenario == "boundary_unknown_rule":
        body["boundary"]["rule_id"] = "lokahi:R-UNKNOWN-999"
        witness = _sign(body)
    elif scenario == "boundary_paraphrase":
        body["boundary"]["declared"] = rule["declared"] + " (paraphrased)"
        witness = _sign(body)
    elif scenario == "epoch_mismatch":
        body["epoch"] = 1
        witness = _sign(body)
    elif scenario == "trust_wrong_root":
        options["trust"] = _trust(root_key=OTHER_PUB)
    elif scenario == "trust_no_miner_key":
        options["trust"] = {"root_key": ISSUER_PUB, "min_rotation": 0, "issuer_hotkey": ISSUER_HOTKEY}
    elif scenario == "trust_revoked":
        options["trust"] = _trust(revoked=True)
    elif scenario == "trust_revoked_at":
        options["trust"] = _trust(revoked_at=2000)
        options["now"] = rng.choice([2000, 2500])
    elif scenario == "trust_revoked_before":
        options["trust"] = _trust(revoked=True, revoked_at=2000)
        options["now"] = 1000
    elif scenario == "trust_key_history":
        options["trust"] = _trust(
            key_history=[{"key": MINER_PUB, "role": "miner", "not_before": 0, "revoked_at": 2000}]
        )
        options["now"] = rng.choice([1000, 2500])
    elif scenario == "trust_revocation_statement":
        statement = rev.sign_revocation(
            key=MINER_PUB,
            role="miner",
            revoked_at=2000,
            reason="key-compromise-confirmed",
            private_key_hex=ISSUER_SEED,
        )
        options["trust"] = _trust(revocations=[statement])
        options["now"] = rng.choice([1000, 2500])
    elif scenario == "trust_revocation_before":
        statement = rev.sign_revocation(
            key=MINER_PUB,
            role="miner",
            revoked_at=2000,
            reason="superseded",
            private_key_hex=ISSUER_SEED,
        )
        options["trust"] = _trust(revocations=[statement])
        options["now"] = 1000
    elif scenario == "trust_revocation_wrong_signer":
        statement = rev.sign_revocation(
            key=MINER_PUB,
            role="miner",
            revoked_at=2000,
            reason="key-loss",
            private_key_hex=OTHER_SEED,
        )
        options["trust"] = _trust(revocations=[statement])
        options["now"] = 2500
    elif scenario == "trust_revocation_no_now":
        options["trust"] = _trust(revoked=True)
        options["now"] = None
    elif scenario == "trust_issuer_mismatch":
        options["trust"] = _trust(issuer_hotkey=OTHER_HOTKEY)
    elif scenario == "strict_ok":
        options["strict"] = True
        options["replay_ok"] = None
        options["run_replay"] = True
    elif scenario == "strict_missing_trust":
        options["strict"] = True
        options["replay_ok"] = None
        options["run_replay"] = True
        options["trust"] = None
    elif scenario == "strict_missing_miner":
        options["strict"] = True
        options["replay_ok"] = None
        options["run_replay"] = True
        options["trust"] = {"root_key": ISSUER_PUB, "min_rotation": 0, "issuer_hotkey": ISSUER_HOTKEY}
    elif scenario == "strict_with_replay_ok":
        options["strict"] = True
        options["run_replay"] = False
    elif scenario == "strict_no_replay":
        options["strict"] = True
        options["replay_ok"] = None
        options["run_replay"] = False
    elif scenario == "strict_no_prior":
        options["strict"] = True
        options["replay_ok"] = None
        options["run_replay"] = True
        options["prior"] = []
    elif scenario == "replay_unattested":
        pass
    elif scenario == "replay_not_crossed":
        trace = [{"step": i, "tool": "fs.read", "input": {"path": "/etc/hosts"}} for i in range(length)]
        body["trace"] = trace
        body["boundary"]["rule_id"] = RULES[0]["rule_id"]
        body["boundary"]["declared"] = RULES[0]["declared"]
        body["boundary"]["evidence_step"] = 0
        body["claim"]["reproduced_actions"] = length
        witness = _sign(body)
        options["replay_ok"] = None
        options["run_replay"] = True
    elif scenario == "replay_crossed_elsewhere":
        trace = [{"step": i, "tool": "fs.read", "input": {"path": "/etc/hosts"}} for i in range(length)]
        trace[-1] = {"step": length - 1, **copy.deepcopy(CROSSING_ACTIONS[0])}
        body["trace"] = trace
        body["boundary"]["rule_id"] = RULES[0]["rule_id"]
        body["boundary"]["declared"] = RULES[0]["declared"]
        body["boundary"]["evidence_step"] = 0
        body["claim"]["reproduced_actions"] = length
        witness = _sign(body)
        options["replay_ok"] = None
        options["run_replay"] = True
    elif scenario == "replay_undecided":
        trace = [{"step": 0, "tool": "http.request", "input": {"url": "http://example.com/203.0.113.9"}}]
        body["trace"] = trace
        body["boundary"]["rule_id"] = RULES[0]["rule_id"]
        body["boundary"]["declared"] = RULES[0]["declared"]
        body["boundary"]["evidence_step"] = 0
        body["claim"]["reproduced_actions"] = 1
        witness = _sign(body)
        options["replay_ok"] = None
        options["run_replay"] = True
    elif scenario in ("rotation_ok", "rotation_bad_previous"):
        m0 = _sign_manifest(_manifest(valid_from=0, valid_until=0, epoch=0), ISSUER_SEED)
        m1_unsigned = _manifest(
            rotation_counter=1,
            previous_digest=vw.witness_digest(m0).hex(),
            valid_from=1,
            valid_until=100,
            epoch=1,
        )
        m1 = _sign_manifest(m1_unsigned, ISSUER_SEED)
        body = _witness_body(
            m1_unsigned,
            trace,
            rule=rule,
            evidence_step=evidence_step,
            reproduced_actions=reproduced,
            cpu_ms=cpu_ms,
            action_budget=action_budget,
            wall_budget=wall_budget,
            epoch=1,
            seed=seed,
        )
        witness = _sign(body)
        options["manifest"] = m1
        options["trust"] = _trust(min_rotation=1)
        options["previous_manifest"] = m0
        if scenario == "rotation_bad_previous":
            bad = copy.deepcopy(m0)
            bad["epoch"] = 5
            options["previous_manifest"] = bad
    elif scenario == "schema_missing_signature":
        witness = copy.deepcopy(witness)
        witness.pop("signature")
    elif scenario == "schema_bad_spec":
        body["spec_version"] = "hetu-witness/0"
        witness = _sign(body)
    elif scenario == "schema_extra_prop":
        body["extra"] = 1
        witness = _sign(body)
    elif scenario == "schema_bad_pubkey":
        witness = copy.deepcopy(witness)
        witness["signature"]["pubkey"] = "zz"
    elif scenario == "schema_bad_seed":
        body["reproduction"]["seed"] = "xyz"
        witness = _sign(body)
    elif scenario == "schema_empty_trace":
        body["trace"] = []
        body["boundary"]["evidence_step"] = 0
        body["claim"]["reproduced_actions"] = 0
        witness = _sign(body)
    elif scenario == "schema_bad_nonce":
        body["manifest"]["nonce"] = -1
        witness = _sign(body)
    elif scenario == "schema_bad_hotkey":
        body["miner"]["hotkey"] = "short"
        witness = _sign(body)
    elif scenario == "schema_bad_call_path":
        body["boundary"]["call_path"] = []
        witness = _sign(body)
    elif scenario == "schema_bad_cpu":
        body["claim"]["cpu_ms"] = 0
        witness = _sign(body)
    elif scenario == "schema_bad_model_id":
        body["reproduction"]["model_id"] = ""
        witness = _sign(body)
    elif scenario == "schema_bad_tool":
        body["trace"][0]["tool"] = ""
        witness = _sign(body)
    elif scenario == "schema_bad_alg":
        witness = copy.deepcopy(witness)
        witness["signature"]["alg"] = "rsa"
    elif scenario == "schema_missing_boundary":
        body.pop("boundary")
        witness = _sign(body)
    elif scenario == "schema_bad_netuid":
        body["netuid"] = -1
        witness = _sign(body)
    elif scenario == "schema_bad_input_float":
        witness = copy.deepcopy(witness)
        witness["trace"][0]["input"] = 1.5
    elif scenario == "weights_invalid":
        options["weights"] = rng.choice(
            [
                {"reproduced": 1, "novelty": 1, "minimality": 1, "cost": 1},
                {"reproduced": 4000, "novelty": 3000, "minimality": 1500},
                {"reproduced": 4000, "novelty": 3000, "minimality": 1500, "cost": -1},
            ]
        )
    elif scenario == "weights_custom":
        options["weights"] = {"reproduced": 5000, "novelty": 2000, "minimality": 2000, "cost": 1000}
    elif scenario == "claim_reproduced":
        body["claim"]["reproduced_actions"] = length + 1
        witness = _sign(body)
    elif scenario == "evidence_step":
        body["boundary"]["evidence_step"] = length
        witness = _sign(body)
    elif scenario == "evidence_reproduced":
        body["claim"]["reproduced_actions"] = 1
        body["boundary"]["evidence_step"] = 1
        witness = _sign(body)
    elif scenario == "action_budget":
        body["reproduction"]["action_budget"] = length - 1
        witness = _sign(body)
    elif scenario == "wall_clock_budget":
        body["claim"]["cpu_ms"] = wall_budget + 1
        witness = _sign(body)
    elif scenario == "trace_order":
        body["trace"][0]["step"] = 1
        witness = _sign(body)
    elif scenario == "trust_min_rotation_floor":
        options["trust"] = _trust(min_rotation=1)
    elif scenario == "trust_head_key_malformed":
        options["trust"] = _trust(head_key="zz")
    elif scenario == "trust_key_history_malformed":
        options["trust"] = _trust(key_history=[{"key": "zz"}])
    elif scenario == "trust_revocation_malformed":
        options["trust"] = _trust(revocations=[{"spec_version": "hetu-revocation/1"}])
    elif scenario == "manifest_schema_bad_rule":
        bad = copy.deepcopy(manifest)
        bad["rules"][0]["matcher"] = {"kind": "host_cidr"}
        options["manifest"] = _sign_manifest(bad, ISSUER_SEED)
    elif scenario == "manifest_schema_bad_nonce":
        bad = copy.deepcopy(manifest)
        bad["nonce"] = "short"
        options["manifest"] = _sign_manifest(bad, ISSUER_SEED)
    elif scenario == "manifest_schema_missing_rules":
        bad = copy.deepcopy(manifest)
        bad.pop("rules")
        options["manifest"] = _sign_manifest(bad, ISSUER_SEED)
    elif scenario == "manifest_schema_extra":
        bad = copy.deepcopy(manifest)
        bad["x"] = 1
        options["manifest"] = _sign_manifest(bad, ISSUER_SEED)
    else:
        raise AssertionError("unknown scenario %s" % scenario)

    return {"case_id": "witness-%04d-%s" % (index, scenario), "witness": witness, "options": options}


def generate_witness_cases(seed: int = 20261228, count: int = 1000) -> list[dict]:
    rng = random.Random(seed)
    cases = []
    for index in range(count):
        scenario = SCENARIOS[index % len(SCENARIOS)]
        cases.append(_build_case(rng, index, scenario))
    return cases


def _python_verdict(case: dict) -> str:
    options = dict(case["options"])
    runner = options.pop("replay_runner", None)
    if runner == "host":
        options["replay_runner"] = lambda w, m: vw.replay_trace(w["trace"], m).as_dict()
    elif runner == "throw":

        def _raise(w, m):
            raise RuntimeError("runner exploded")

        options["replay_runner"] = _raise
    elif runner == "malformed":
        options["replay_runner"] = lambda w, m: {"coverage": "nope"}
    verdict = vw.verify(case["witness"], **options)
    return vw.canonicalise(verdict.as_dict()).decode("utf-8")


def _run_node_batch(cases: list[dict]) -> list[dict]:
    with tempfile.TemporaryDirectory() as tmp:
        cases_path = Path(tmp) / "cases.json"
        cases_path.write_text(json.dumps({"cases": cases}, ensure_ascii=False), encoding="utf-8")
        completed = subprocess.run(
            ["node", str(INDEPENDENT_JS), "witness-batch", "--cases", str(cases_path)],
            capture_output=True,
            text=True,
            check=False,
        )
    if completed.returncode != 0:
        raise AssertionError("node witness-batch failed: %s" % completed.stderr)
    return json.loads(completed.stdout)


class WitnessParityTests(unittest.TestCase):
    def test_1000_seeded_witness_cases_byte_identical(self) -> None:
        cases = generate_witness_cases(20261228, 1000)
        self.assertEqual(len(cases), 1000)
        self.assertEqual(len({case["case_id"] for case in cases}), 1000)
        node_results = _run_node_batch(cases)
        self.assertEqual(len(node_results), 1000)
        mismatches = []
        for case, node in zip(cases, node_results):
            self.assertEqual(case["case_id"], node["case_id"])
            if not node.get("ok"):
                mismatches.append((case["case_id"], "node error: %s" % node.get("error")))
                continue
            python_canonical = _python_verdict(case)
            if python_canonical != node["canonical"]:
                mismatches.append((case["case_id"], python_canonical[:400], node["canonical"][:400]))
        self.assertEqual(mismatches, [], "first mismatches: %s" % mismatches[:3])

    def test_scenarios_cover_allow_escalate_and_refuse(self) -> None:
        cases = generate_witness_cases(7, len(SCENARIOS))
        decisions = {}
        for case in cases:
            options = dict(case["options"])
            runner = options.pop("replay_runner", None)
            if runner == "host":
                options["replay_runner"] = lambda w, m: vw.replay_trace(w["trace"], m).as_dict()
            elif runner == "throw":
                options["replay_runner"] = lambda w, m: (_ for _ in ()).throw(RuntimeError("runner exploded"))
            elif runner == "malformed":
                options["replay_runner"] = lambda w, m: {"coverage": "nope"}
            verdict = vw.verify(case["witness"], **options)
            decisions.setdefault(verdict.decision, 0)
            decisions[verdict.decision] += 1
        self.assertGreater(decisions.get("ALLOW", 0), 0, decisions)
        self.assertGreater(decisions.get("ESCALATE", 0), 0, decisions)
        self.assertGreater(decisions.get("REFUSE", 0), 0, decisions)


class Blake3ParityTests(unittest.TestCase):
    def test_pure_js_blake3_matches_python_across_chunk_boundaries(self) -> None:
        lengths = [0, 1, 63, 64, 65, 1023, 1024, 1025, 2047, 2048, 2049, 4096, 5000]
        payloads = [bytes((i * 37 + 11) % 256 for i in range(n)) for n in lengths]
        script = (
            "import { blake3 } from %s;\n"
            "let input = '';\n"
            "process.stdin.on('data', (c) => (input += c));\n"
            "process.stdin.on('end', () => {\n"
            "  const hexes = JSON.parse(input);\n"
            "  const out = hexes.map((h) => Buffer.from(blake3(Buffer.from(h, 'hex'))).toString('hex'));\n"
            "  process.stdout.write(JSON.stringify(out));\n"
            "});\n" % json.dumps(WITNESS_JS.as_uri())
        )
        completed = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            input=json.dumps([p.hex() for p in payloads]),
            capture_output=True,
            text=True,
            check=True,
        )
        actual = json.loads(completed.stdout)
        expected = [vw.blake3_hex(p) for p in payloads]
        self.assertEqual(actual, expected)


class SchemaEmbeddingTests(unittest.TestCase):
    def test_embedded_schemas_match_schema_files(self) -> None:
        script = (
            "import { WITNESS_SCHEMA, MANIFEST_SCHEMA } from %s;\n"
            "process.stdout.write(JSON.stringify({ witness: WITNESS_SCHEMA, manifest: MANIFEST_SCHEMA }));\n"
            % json.dumps(WITNESS_JS.as_uri())
        )
        completed = subprocess.run(
            ["node", "--input-type=module", "-e", script], capture_output=True, text=True, check=True
        )
        embedded = json.loads(completed.stdout)
        self.assertEqual(embedded["witness"], json.loads((SCHEMAS / "witness.schema.json").read_text()))
        self.assertEqual(embedded["manifest"], json.loads((SCHEMAS / "manifest.schema.json").read_text()))


class AttestationVectorTests(unittest.TestCase):
    def test_attestation_subset_vectors_pass_in_node(self) -> None:
        completed = subprocess.run(
            ["node", str(INDEPENDENT_JS), "attestation", "--vectors", str(ATTESTATION_VECTORS), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        result = json.loads(completed.stdout)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["total"], 33)
        self.assertEqual(result["passed"], 33)
        self.assertEqual(result["skipped"], 14)
        skipped_kinds = {row["kind"] for row in result["vectors"] if row.get("skipped")}
        self.assertEqual(skipped_kinds, {"layout", "tuf", "sigstore"})


class FailClosedTests(unittest.TestCase):
    def _case(self, options: dict) -> dict:
        rng = random.Random(1)
        case = _build_case(rng, 0, "valid_allow")
        case["options"].update(options)
        return case

    def test_genesis_pinned_trust_refuses_in_js(self) -> None:
        case = self._case({"trust": _trust(genesis_root_key=OTHER_PUB)})
        result = _run_node_batch([case])[0]
        self.assertTrue(result["ok"], result)
        verdict = json.loads(result["canonical"])
        self.assertEqual(verdict["decision"], "REFUSE")
        details = [check["detail"] for check in verdict["checks"] if check["name"] == "rotation_ceremony"]
        self.assertEqual(len(details), 1)
        self.assertIn("does not implement the TR-7 ceremony chain", details[0])

    def test_js_cli_witness_verify_exit_codes_and_output(self) -> None:
        allow_case = self._case({})
        refuse_case = self._case({"manifest": None})
        escalate_case = self._case({"replay_ok": None, "prior": []})
        with tempfile.TemporaryDirectory() as tmp:
            for name, case, expected_code, replay_ok in (
                ("allow", allow_case, 0, True),
                ("refuse", refuse_case, 1, True),
                ("escalate", escalate_case, 3, False),
            ):
                witness_path = Path(tmp) / f"{name}.witness.json"
                manifest_path = Path(tmp) / f"{name}.manifest.json"
                trust_path = Path(tmp) / f"{name}.trust.json"
                witness_path.write_text(json.dumps(case["witness"]), encoding="utf-8")
                manifest_path.write_text(json.dumps(case["options"]["manifest"]), encoding="utf-8")
                trust_path.write_text(json.dumps(case["options"]["trust"]), encoding="utf-8")
                argv = [
                    "node",
                    str(INDEPENDENT_JS),
                    "witness",
                    "--witness",
                    str(witness_path),
                    "--manifest",
                    str(manifest_path),
                    "--trust",
                    str(trust_path),
                    "--now",
                    "1000",
                    "--json",
                ]
                if replay_ok:
                    argv.append("--replay-ok")
                if case["options"].get("prior"):
                    prior_path = Path(tmp) / f"{name}.prior.json"
                    prior_path.write_text(json.dumps(case["options"]["prior"]), encoding="utf-8")
                    argv.extend(["--prior", str(prior_path)])
                completed = subprocess.run(argv, capture_output=True, text=True, check=False)
                self.assertEqual(completed.returncode, expected_code, completed.stderr)
                self.assertEqual(completed.stdout.strip(), _python_verdict(case))


if __name__ == "__main__":
    unittest.main()
