# -*- coding: utf-8 -*-
"""FROST Phase 0 (design: FROST-DESIGN-2026-12-11.md §4 Phase 0) / L-02 tests.

Phase 0 is evidence honesty, no new crypto:
  1. per-validator self-keygen (no single process mints every validator key);
  2. Layer-A approval signatures are written into the ledger (`layerA`);
  3. the offline verifier recounts quorum from that ledgered evidence when
     an approvers registry is supplied, and reports inconclusive (exit 2)
     — never a silent pass — when a quorum-claiming entry has no evidence.

Naming follows tests/test_audit_regressions.py (TestXxx classes by finding).

Run: python -m pytest tests/test_frost_phase0.py -q
"""
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import lokahi  # noqa: E402
from lokahi import Signer, canonical, digest  # noqa: E402

CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None
NOW = 1_800_000_000.0  # 2027-01-15, mirrors test_audit_regressions
KEY = b"audit-regression-manifest-key-000000"


def run_sign(args, env_extra=None):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, os.path.join("tools", "lokahi_sign.py"), *args],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )


def run_verify(args):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "tools.verify_ledger", *args],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )


# ---------------------------------------------------------------------------
# 1. Keygen separation (FROST design §1.1 / §4 Phase 0.1)
# ---------------------------------------------------------------------------

@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "cryptography extra not installed")
class TestL02FrostPhase0KeygenSeparation(unittest.TestCase):
    def test_per_validator_keygen_writes_only_own_key_and_pubkey(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "validator0.key")
            proc = run_sign(["keygen", "--validator", "--operator", "validator:0",
                             "--out", out])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            # Exactly this validator's private key + its public key file.
            self.assertEqual(sorted(os.listdir(tmp)),
                             ["validator0.key", "validator0.key.pub"])
            with open(out, encoding="ascii") as f:
                private_text = f.read().strip()
            # Existing manifest key format: ed25519:<64 hex seed>.
            self.assertTrue(private_text.startswith("ed25519:"))
            seed = bytes.fromhex(private_text[len("ed25519:"):])
            self.assertEqual(len(seed), 32)
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
            with open(out + ".pub", encoding="ascii") as f:
                pub_hex = f.read().strip()
            from lokahi_consent import Ed25519Signer
            signer = Ed25519Signer.from_private_bytes(seed)
            self.assertEqual(pub_hex, signer.public_bytes().hex())
            self.assertIn(pub_hex, proc.stdout)

    def test_two_validators_private_keys_never_coexist_in_one_invocation(self):
        """Each validator keygens in its own process/dir; neither dir holds
        the other's private seed (the old mass-mint violated exactly this)."""
        with tempfile.TemporaryDirectory() as tmp:
            seeds = {}
            for i in (0, 1):
                vdir = os.path.join(tmp, f"v{i}")
                os.makedirs(vdir)
                out = os.path.join(vdir, "me.key")
                proc = run_sign(["keygen", "--validator", "--operator", f"validator:{i}",
                                 "--out", out])
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                with open(out, encoding="ascii") as f:
                    seeds[i] = f.read().strip().split(":", 1)[1]
            for i in (0, 1):
                vdir = os.path.join(tmp, f"v{i}")
                self.assertEqual(sorted(os.listdir(vdir)), ["me.key", "me.key.pub"])
                for name in os.listdir(vdir):
                    with open(os.path.join(vdir, name), encoding="ascii") as f:
                        blob = f.read()
                    self.assertNotIn(seeds[1 - i], blob,
                                     f"validator {1-i}'s private seed leaked into validator {i}'s dir")

    def test_mass_mint_refused_without_demo_only_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "validators")
            proc = run_sign(["keygen", "--threshold", "2", "--n", "3",
                             "--out-dir", out_dir])
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertFalse(os.path.exists(out_dir),
                             "refused mass-mint must not create any key material")
            self.assertIn("demo-only", proc.stderr.lower() + proc.stdout.lower())

    def test_mass_mint_removed_no_demo_exception_even_in_production_env(self):
        """FROST Phase 0 §4.1 replaces central minting outright: the
        threshold mass-mint is removed, so --demo-only (now a deprecated
        no-op flag) and a production env both still refuse and write
        nothing. (Recovery completion: the dead agent had demoted the
        mint to a demo-only mode instead of removing it; the design says
        replace, and the recovery scope is per-validator keygen +
        pubkey registration only.)"""
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "validators")
            for extra in (["--demo-only"], []):
                proc = run_sign(["keygen", "--threshold", "2", "--n", "3",
                                 "--out-dir", out_dir, *extra],
                                env_extra={"LOKAHI_ENV": "production"})
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertFalse(os.path.exists(out_dir))
            proc = run_sign(["keygen", "--threshold", "2", "--n", "3",
                             "--out-dir", out_dir, "--demo-only"])
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertFalse(os.path.exists(out_dir))

    def test_registration_assembly_uses_pubkeys_only_in_existing_format(self):
        import lokahi_sign
        with tempfile.TemporaryDirectory() as tmp:
            pubhex = {}
            for i in range(3):
                vdir = os.path.join(tmp, f"v{i}")
                os.makedirs(vdir)
                out = os.path.join(vdir, "me.key")
                self.assertEqual(lokahi_sign.main(
                    ["keygen", "--validator", "--operator", f"validator:{i}",
                     "--out", out]), 0)
                with open(out + ".pub", encoding="ascii") as f:
                    pubhex[f"validator:{i}"] = f.read().strip()

            registry = os.path.join(tmp, "approvers.json")
            args = ["register-validators", "--threshold", "2", "--n", "3",
                    "--group", "water-board", "--out", registry]
            for op in sorted(pubhex):
                args += ["--pubkey", f"{op}={os.path.join(tmp, 'v' + op.split(':')[1], 'me.key.pub')}"]
            self.assertEqual(lokahi_sign.main(args), 0)
            with open(registry, encoding="utf-8") as f:
                config = json.load(f)
            self.assertEqual(config["threshold"], {"m": 2, "n": 3})
            self.assertEqual(config["validators"], pubhex)
            self.assertEqual(config["groups"]["water-board"], sorted(pubhex))
            # No private seed anywhere in the registry.
            blob = open(registry, encoding="utf-8").read()
            for i in range(3):
                with open(os.path.join(tmp, f"v{i}", "me.key"), encoding="ascii") as f:
                    self.assertNotIn(f.read().strip().split(":", 1)[1], blob)

    def test_registration_rejects_wrong_count_duplicate_key_and_bad_hex(self):
        import lokahi_sign
        with tempfile.TemporaryDirectory() as tmp:
            pub0 = "ab" * 32
            pub1 = "cd" * 32
            registry = os.path.join(tmp, "approvers.json")
            # Fewer than n pubkeys.
            rc = lokahi_sign.register_validators(
                {"validator:0": pub0}, m=2, n=3, out_path=registry)
            self.assertEqual(rc, 2)
            self.assertFalse(os.path.exists(registry))
            # Same public key registered to two operators.
            rc = lokahi_sign.register_validators(
                {"validator:0": pub0, "validator:1": pub0, "validator:2": pub1},
                m=2, n=3, out_path=registry)
            self.assertEqual(rc, 2)
            self.assertFalse(os.path.exists(registry))
            # Malformed pubkey hex.
            rc = lokahi_sign.register_validators(
                {"validator:0": "zz", "validator:1": pub0, "validator:2": pub1},
                m=2, n=3, out_path=registry)
            self.assertEqual(rc, 2)
            self.assertFalse(os.path.exists(registry))


# ---------------------------------------------------------------------------
# Fixtures shared by evidence / recount tests (mirrors test_audit_regressions)
# ---------------------------------------------------------------------------

def _validator_set(n=3):
    from lokahi_consent import Ed25519Signer, Ed25519Verifier
    verifiers, seeds = {}, {}
    for i in range(n):
        s = Ed25519Signer.generate()
        verifiers[f"validator:{i}"] = Ed25519Verifier.from_public_bytes(s.public_bytes())
        seeds[f"validator:{i}"] = s.private_bytes().hex()
    return verifiers, seeds


def _manifest(signer, **over):
    m = lokahi.Manifest(
        node="audit-node",
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 1, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:audit.example/steward",
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "email_author": {"class": "irreversible", "args": {"meter_id": "meter_id"}},
        },
    )
    for k, v in over.items():
        setattr(m, k, v)
    return m.sign(signer)


def _call(tool, args, msg_id=1):
    return {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
            "params": {"name": tool, "arguments": args}}


def _sign_vote(digest_str, seeds, op, decision, tag, idx):
    from lokahi_consent import Ed25519Signer
    signer = Ed25519Signer.from_private_bytes(bytes.fromhex(seeds[op]))
    return lokahi.Approval(op, f"device-{idx}", decision, digest_str,
                           "2030-01-01T00:00:00Z", f"{tag}-{op}").sign(signer)


def _gateway(manifest, signer, verifiers, store):
    from lokahi_consent import ConsentFramework, Threshold
    from mcp_stdio_proxy import LokahiMCPGateway
    framework = ConsentFramework(manifest, verifiers, threshold=Threshold(2, 3))
    return LokahiMCPGateway(manifest, signer, approvers={}, approval_store=store,
                            consent_framework=framework)


def _approvers_registry(verifiers):
    return {
        "threshold": {"m": 2, "n": 3},
        "validators": {op: v.public_bytes().hex() for op, v in sorted(verifiers.items())},
    }


def _write_jsonl(path, entries):
    with open(path, "w", encoding="utf-8") as f:
        for entry in entries:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
    return path


def _layera_sha(layer_a):
    payload = {"yes": layer_a.get("yes", []), "no": layer_a.get("no", [])}
    return hashlib.sha256(canonical(payload)).hexdigest()


def _rehash_chain(entries):
    """Re-seal a tampered chain (the compromised-gate move): fix prev links
    and entry hashes so the hash chain alone verifies clean."""
    out = [dict(e) for e in entries]
    prev = lokahi.GENESIS
    for e in out:
        e["prev"] = prev
        body = {k: v for k, v in e.items() if k != "hash"}
        e["hash"] = digest(int(e.get("canon", lokahi.CANON_PY)), body)
        prev = e["hash"]
    return out


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "cryptography extra not installed")
class TestL02FrostPhase0LedgerEvidence(unittest.TestCase):
    def setUp(self):
        from mcp_stdio_proxy import ApprovalStore
        self.signer = Signer(KEY)
        self.verifiers, self.seeds = _validator_set(3)
        self.manifest = _manifest(self.signer)
        self.store = ApprovalStore()
        self.gw = _gateway(self.manifest, self.signer, self.verifiers, self.store)

    def _quorum_call(self, extra_no=()):
        first = self.gw.intercept(_call("email_author", {"meter_id": "M-1"}), now=NOW)
        self.assertFalse(first.get("allowed"))
        digest_str = first["error"]["data"]["action_digest"]
        for i, op in enumerate(["validator:0", "validator:1"]):
            self.store.add(_sign_vote(digest_str, self.seeds, op, "yes", "y", i))
        for i, op in enumerate(extra_no):
            self.store.add(_sign_vote(digest_str, self.seeds, op, "no", "n", i))
        return self.gw.intercept(_call("email_author", {"meter_id": "M-1"}, 2), now=NOW)

    def test_compliant_entry_carries_layera_signatures(self):
        result = self._quorum_call()
        self.assertTrue(result.get("allowed"), result)
        entry = self.gw.ledger.entries[-1]
        self.assertEqual(entry["verdict"], "compliant")
        self.assertIn("layerA", entry)
        layer_a = entry["layerA"]
        self.assertEqual([v["operator"] for v in layer_a["yes"]],
                         ["validator:0", "validator:1"])
        self.assertEqual(layer_a["no"], [])
        for vote in layer_a["yes"]:
            self.assertEqual(len(vote["signature"]), 128)
            int(vote["signature"], 16)  # hex
            self.assertEqual(vote["decision"], "yes")
            self.assertEqual(vote["action_digest"], entry["action_digest"])
        self.assertEqual(layer_a["approvals_sha256"], _layera_sha(layer_a))
        self.assertEqual(self.gw.ledger.verify(), (True, len(self.gw.ledger.entries)))

    def test_dissent_entry_carries_no_votes(self):
        result = self._quorum_call(extra_no=["validator:0", "validator:1"])
        self.assertFalse(result.get("allowed"))
        entry = self.gw.ledger.entries[-1]
        self.assertEqual(entry["verdict"], "forbidden")
        self.assertIn("suspended_by_ring", entry["reasons"])
        self.assertEqual([v["operator"] for v in entry["layerA"]["no"]],
                         ["validator:0", "validator:1"])
        self.assertTrue(all(v["decision"] == "no" for v in entry["layerA"]["no"]))

    def test_fast_path_entry_has_no_layera(self):
        result = self.gw.intercept(_call("read_meter", {"meter_id": "M-1"}), now=NOW)
        self.assertTrue(result.get("allowed"), result)
        entry = self.gw.ledger.entries[-1]
        self.assertEqual(entry.get("quorum_required"), 0)
        self.assertNotIn("layerA", entry)


# ---------------------------------------------------------------------------
# 3. Verifier recount (FROST design §2.5 step 3, Phase-0 subset)
# ---------------------------------------------------------------------------

@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "cryptography extra not installed")
class TestL02FrostPhase0VerifierRecount(unittest.TestCase):
    def setUp(self):
        from mcp_stdio_proxy import ApprovalStore
        self.signer = Signer(KEY)
        self.verifiers, self.seeds = _validator_set(3)
        self.manifest = _manifest(self.signer)
        self.store = ApprovalStore()
        self.gw = _gateway(self.manifest, self.signer, self.verifiers, self.store)
        first = self.gw.intercept(_call("email_author", {"meter_id": "M-1"}), now=NOW)
        self.assertFalse(first.get("allowed"))
        digest_str = first["error"]["data"]["action_digest"]
        for i, op in enumerate(["validator:0", "validator:1"]):
            self.store.add(_sign_vote(digest_str, self.seeds, op, "yes", "y", i))
        result = self.gw.intercept(_call("email_author", {"meter_id": "M-1"}, 2), now=NOW)
        self.assertTrue(result.get("allowed"), result)
        self.entries = [dict(e) for e in self.gw.ledger.entries]

    def _registry_file(self, tmp):
        path = os.path.join(tmp, "approvers.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(_approvers_registry(self.verifiers), f)
        return path

    def _run_verify(self, tmp, entries, *extra):
        path = _write_jsonl(os.path.join(tmp, "ledger.jsonl"), entries)
        return run_verify(["--ledger", path, "--approvers", self._registry_file(tmp),
                           "--json", *extra])

    def test_valid_evidence_recounts_to_quorum_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run_verify(tmp, self.entries)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["valid"])
            self.assertEqual(report["consent"], "checked")
            self.assertGreaterEqual(report["consent_checked"], 1)

    def test_chain_only_without_approvers_is_not_a_recount(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(os.path.join(tmp, "ledger.jsonl"), self.entries)
            proc = run_verify(["--ledger", path, "--json"])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["consent"], "not_requested")

    def test_dropped_vote_recount_mismatch_is_caught(self):
        """Compromised gate drops a yes vote and re-seals the chain: claimed
        quorum_met=2 but only one valid signature remains -> exit 1."""
        tampered = [dict(e) for e in self.entries]
        last = tampered[-1]
        last["layerA"] = dict(last["layerA"])
        last["layerA"]["yes"] = last["layerA"]["yes"][:1]
        last["layerA"]["approvals_sha256"] = _layera_sha(last["layerA"])
        tampered = _rehash_chain(tampered)
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run_verify(tmp, tampered)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(report["valid"])
            self.assertEqual(report["reason"], "consent-recount-mismatch")

    def test_tampered_signature_is_caught(self):
        tampered = [dict(e) for e in self.entries]
        last = tampered[-1]
        last["layerA"] = dict(last["layerA"])
        yes = [dict(v) for v in last["layerA"]["yes"]]
        sig = yes[0]["signature"]
        yes[0]["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        last["layerA"]["yes"] = yes
        last["layerA"]["approvals_sha256"] = _layera_sha(last["layerA"])
        tampered = _rehash_chain(tampered)
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run_verify(tmp, tampered)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["reason"], "consent-recount-mismatch")

    def test_legacy_entry_without_evidence_is_inconclusive_not_pass(self):
        legacy = []
        for e in self.entries:
            e = dict(e)
            e.pop("layerA", None)
            legacy.append(e)
        legacy = _rehash_chain(legacy)
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run_verify(tmp, legacy)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(report["valid"])
            self.assertEqual(report["reason"], "consent-evidence-missing")

    def test_inflated_quorum_claim_is_caught(self):
        """Re-sealed chain, votes intact, quorum_met inflated 2 -> 99:
        the recount (2) contradicts the claim -> exit 1."""
        tampered = [dict(e) for e in self.entries]
        tampered[-1]["quorum_met"] = 99
        tampered = _rehash_chain(tampered)
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run_verify(tmp, tampered)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["reason"], "consent-recount-mismatch")

    def test_f01_residency_refusal_with_quorum_evidence_recounts_clean(self):
        """F-01 + Phase 0: a full valid quorum cannot override a residency
        refusal, and the resulting entry must still recount clean offline.

        The entry carries quorum_required=0/quorum_met=0 (the engine
        Decision defaults preserved by merge invariant 1) while layerA
        ledgers the 2 valid yes votes. Recovery regression: the dead
        agent's verifier compared quorum_met=0 against the recount (2)
        and failed this legitimate entry exit 1."""
        from mcp_stdio_proxy import ApprovalStore
        manifest = _manifest(self.signer, tools={
            "send_to_us_cloud": {
                "class": "irreversible", "stores_in": ["US"],
                "args": {"meter_id": "meter_id"},
            },
        })
        store = ApprovalStore()
        gw = _gateway(manifest, self.signer, self.verifiers, store)
        first = gw.intercept(_call("send_to_us_cloud", {"meter_id": "M-1"}), now=NOW)
        self.assertFalse(first.get("allowed"), first)
        digest_str = first["error"]["data"]["action_digest"]
        for i, op in enumerate(["validator:0", "validator:1"]):
            store.add(_sign_vote(digest_str, self.seeds, op, "yes", "y", i))
        result = gw.intercept(_call("send_to_us_cloud", {"meter_id": "M-1"}, 2), now=NOW)
        self.assertFalse(result.get("allowed"), result)
        self.assertIn("residency_violation:US", result["error"]["data"]["reasons"])
        entry = gw.ledger.entries[-1]
        self.assertEqual(entry["verdict"], "forbidden")
        self.assertEqual(entry["quorum_required"], 0)
        self.assertEqual(len(entry["layerA"]["yes"]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run_verify(tmp, [dict(e) for e in gw.ledger.entries])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["valid"])
            self.assertEqual(report["consent"], "checked")

    def test_bad_approvers_file_exit_3(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _write_jsonl(os.path.join(tmp, "ledger.jsonl"), self.entries)
            bad = os.path.join(tmp, "approvers.json")
            with open(bad, "w", encoding="utf-8") as f:
                f.write("not json\n")
            proc = run_verify(["--ledger", path, "--approvers", bad, "--json"])
            self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["reason"], "bad-approvers")


# ---------------------------------------------------------------------------
# 4. I3 recount fingerprint walk (I3-APPROVAL-ONCE-DESIGN-2026-12-11.md §4/§5)
#
# The per-entry recount above re-runs check_consent's loop with a fresh
# seen_nonces per entry, so the same signed approval copied into two
# compliant entries recounts clean in each entry separately. The walk adds
# the cross-entry single-use check the design requires regardless of the
# gateway Q1 ruling: a spent approval fingerprint (operator:nonce, the
# identity lokahi_temporal.check_replay uses) appearing on compliant
# entries twice is a recount mismatch.
# ---------------------------------------------------------------------------

@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "cryptography extra not installed")
class TestI3RecountFingerprintWalk(unittest.TestCase):
    def setUp(self):
        from mcp_stdio_proxy import ApprovalStore
        self.signer = Signer(KEY)
        self.verifiers, self.seeds = _validator_set(3)
        self.manifest = _manifest(self.signer)
        self.store = ApprovalStore()
        self.gw = _gateway(self.manifest, self.signer, self.verifiers, self.store)
        first = self.gw.intercept(_call("email_author", {"meter_id": "M-1"}), now=NOW)
        self.assertFalse(first.get("allowed"))
        digest_str = first["error"]["data"]["action_digest"]
        for i, op in enumerate(["validator:0", "validator:1"]):
            self.store.add(_sign_vote(digest_str, self.seeds, op, "yes", "y", i))
        result = self.gw.intercept(_call("email_author", {"meter_id": "M-1"}, 2), now=NOW)
        self.assertTrue(result.get("allowed"), result)
        self.entries = [dict(e) for e in self.gw.ledger.entries]

    def _registry_file(self, tmp):
        path = os.path.join(tmp, "approvers.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(_approvers_registry(self.verifiers), f)
        return path

    def _run_verify(self, tmp, entries, *extra):
        path = _write_jsonl(os.path.join(tmp, "ledger.jsonl"), entries)
        return run_verify(["--ledger", path, "--approvers", self._registry_file(tmp),
                           "--json", *extra])

    def test_same_approval_reused_across_two_compliant_entries_is_consent_replay_reuse(self):
        """(a) The same signed yes votes (same operator:nonce fingerprints,
        same bound digest) ledgered on two distinct compliant entries must
        fail the recount at the second entry: consent-replay-reuse, exit 1.
        Each entry recounts clean alone (per-entry seen_nonces), so only the
        cross-entry spent walk can catch this."""
        dup = dict(self.entries[-1])
        self.assertEqual(dup["verdict"], "compliant")
        dup["seq"] = len(self.entries)
        crafted = _rehash_chain([dict(e) for e in self.entries] + [dup])
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run_verify(tmp, crafted)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(report["valid"])
            self.assertEqual(report["reason"], "consent-replay-reuse")
            self.assertEqual(report["first_bad_line"], len(crafted))

    def test_distinct_fresh_approvals_same_digest_recount_clean_q1_boundary(self):
        """(b) Characterization of the Q1-pending boundary: two compliant
        entries bound to the SAME action_digest but carrying distinct fresh
        approvals (new nonces + signatures, i.e. a fresh quorum repeat)
        recount clean. The walk flags only same-approval reuse; refusing a
        fresh-quorum identical-digest repeat (decision_replayed) is the
        gateway-gate territory Salik's Q1 ruling governs, deliberately not
        implemented in the recount walk."""
        original = self.entries[-1]
        digest_str = original["action_digest"]
        fresh_yes = [
            _sign_vote(digest_str, self.seeds, op, "yes", "fresh", i).to_dict()
            for i, op in enumerate(["validator:0", "validator:1"])
        ]
        orig_fps = {f"{v['operator']}:{v['nonce']}" for v in original["layerA"]["yes"]}
        fresh_fps = {f"{v['operator']}:{v['nonce']}" for v in fresh_yes}
        self.assertFalse(orig_fps & fresh_fps)
        dup = dict(original)
        dup["seq"] = len(self.entries)
        dup["layerA"] = {
            "yes": fresh_yes, "no": [],
            "approvals_sha256": _layera_sha({"yes": fresh_yes, "no": []}),
        }
        if "approval_fingerprints" in dup:
            dup["approval_fingerprints"] = sorted(fresh_fps)
        crafted = _rehash_chain([dict(e) for e in self.entries] + [dup])
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run_verify(tmp, crafted)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["valid"])

    def test_legacy_entry_without_layera_stays_inconclusive_exit2_under_walk(self):
        """(c) Legacy quorum-claiming entries with no layerA keep the
        existing exit-2 inconclusive path (consent-evidence-missing)
        unchanged; the walk neither passes nor crashes on them."""
        legacy = []
        for e in self.entries:
            e = dict(e)
            e.pop("layerA", None)
            legacy.append(e)
        legacy = _rehash_chain(legacy)
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run_verify(tmp, legacy)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(report["valid"])
            self.assertEqual(report["reason"], "consent-evidence-missing")

    def test_f01_residency_refusal_with_quorum_recounts_clean_under_walk(self):
        """(d) F-01 pattern: a full valid quorum cannot override a residency
        refusal, and the forbidden entry still recounts clean. Forbidden
        entries do not spend approval fingerprints (check_replay collects
        spent fingerprints from compliant entries only), so the walk must
        not flag this entry."""
        from mcp_stdio_proxy import ApprovalStore
        manifest = _manifest(self.signer, tools={
            "send_to_us_cloud": {
                "class": "irreversible", "stores_in": ["US"],
                "args": {"meter_id": "meter_id"},
            },
        })
        store = ApprovalStore()
        gw = _gateway(manifest, self.signer, self.verifiers, store)
        first = gw.intercept(_call("send_to_us_cloud", {"meter_id": "M-1"}), now=NOW)
        self.assertFalse(first.get("allowed"), first)
        digest_str = first["error"]["data"]["action_digest"]
        for i, op in enumerate(["validator:0", "validator:1"]):
            store.add(_sign_vote(digest_str, self.seeds, op, "yes", "y", i))
        result = gw.intercept(_call("send_to_us_cloud", {"meter_id": "M-1"}, 2), now=NOW)
        self.assertFalse(result.get("allowed"), result)
        self.assertIn("residency_violation:US", result["error"]["data"]["reasons"])
        entry = gw.ledger.entries[-1]
        self.assertEqual(entry["verdict"], "forbidden")
        self.assertEqual(len(entry["layerA"]["yes"]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run_verify(tmp, [dict(e) for e in gw.ledger.entries])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
