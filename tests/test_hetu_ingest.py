# -*- coding: utf-8 -*-
"""Tests for the lokahi -> Hetu IR v0 ingest adapter (E10, Wave 6).

Fixtures are real lokahi artifacts built through the repo's own code paths
(``Ledger.append`` + ``lokahi_evidence.build_evidence`` /
``build_range_evidence``), so the entries carry exactly the fields the
ledger writes today. The adapter under test is stdlib-only:
``tools/hetu_ingest.py``.

Expected behaviour pinned here (design LOKAHI-HETU-ADAPTER-DESIGN):

* subject.id <- entry requester; actions renumbered 1..N (ledger ``seq``
  is a global chain index, not a within-bundle step);
* only ``tool_not_in_manifest:<tool>`` replays as-is (``tool_absent``);
  every other reason family is an unattested rule (``kind: null``);
* lokahi SHA-256 digests are provenance-only, carried verbatim and marked
  unverified -- never transplanted into ``source_digest`` (fresh BLAKE3
  over RFC 8785 canonical bytes of the raw bundle);
* floats anywhere in the bundle refuse ingest with a named reason;
* a tampered lokahi digest changes provenance only, never the claims
  (ingest verifies nothing -- Hetu posture);
* only FORBIDDEN entries produce evidence (attempted crossing semantics).

Run: python -m pytest tests/test_hetu_ingest.py
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import Action, Decision, Ledger, Manifest, Signer  # noqa: E402
from lokahi_evidence import build_evidence, build_range_evidence, policy_sha256  # noqa: E402
from hetu_ingest import (  # noqa: E402
    HetuIngestError,
    blake3_hex,
    canonicalise_rfc8785,
    ingest_bundle,
    main,
)

KEY = b"hetu-ingest-manifest-key-0000"
NOW = 1_800_000_000
NODE = "hetu-ingest-node"
REQUESTER = "agent:mcp-client"


def make_manifest() -> Manifest:
    return Manifest(
        node=NODE,
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:hetu-ingest.example/steward",
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
        },
    ).sign(Signer(KEY))


def make_action(tool: str, requester: str = REQUESTER) -> Action:
    return Action(
        requester=requester,
        tool=tool,
        features=["meter_id"] if tool == "read_meter" else [],
        jurisdiction="IN-DL",
        requester_operator="org:local-operator",
        purpose=f"mcp:{tool}",
    )


def make_ledger(specs) -> tuple[Ledger, Manifest]:
    """specs: list of (verdict, tool, reasons, requester)."""
    manifest = make_manifest()
    ledger = Ledger()
    for index, (verdict, tool, reasons, requester) in enumerate(specs):
        ledger.append(
            Decision(verdict, reasons),
            make_action(tool, requester),
            manifest,
            ts=NOW + index * 10,
            extra={"action_digest": "%064x" % (index + 1)},
        )
    return ledger, manifest


def single_bundle(specs, seq=0) -> dict:
    ledger, manifest = make_ledger(specs)
    return build_evidence(ledger.entries, seq, manifest, created_at=NOW)


def forbidden_tool_absent_bundle() -> dict:
    return single_bundle(
        [("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], REQUESTER)]
    )


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "tools.hetu_ingest", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )


def write_bundle(tmp: str, bundle: dict, name: str = "bundle.json") -> str:
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(bundle, handle)
    return path


class TestSingleForbiddenAttested(unittest.TestCase):
    def setUp(self):
        self.bundle = forbidden_tool_absent_bundle()
        self.entry = self.bundle["decision"]
        self.result = ingest_bundle(copy.deepcopy(self.bundle))
        self.doc = self.result.document

    def test_fixture_entry_shape_is_real_ledger_format(self):
        self.assertEqual(self.entry["outcome"], "FORBIDDEN")
        for field in ("seq", "ts", "node", "requester", "tool", "verdict",
                      "outcome", "on_fail", "reasons", "prev", "hash"):
            self.assertIn(field, self.entry)

    def test_ir_envelope_fields(self):
        self.assertEqual(self.doc["ir_version"], "0.1")
        self.assertEqual(self.doc["source_format"], "lokahi")
        self.assertEqual(len(self.doc["source_digest"]), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in self.doc["source_digest"]))
        # Re-canonicalised, never transplanted: not the lokahi SHA-256 hash.
        self.assertNotEqual(self.doc["source_digest"], self.entry["hash"])
        self.assertEqual(
            self.doc["source_digest"],
            blake3_hex(canonicalise_rfc8785(self.bundle)),
        )

    def test_subject_from_requester(self):
        self.assertEqual(
            self.doc["subject"], {"kind": "lokahi_requester", "id": REQUESTER}
        )

    def test_action_renumbered_with_outcome_and_ts(self):
        self.assertEqual(
            self.doc["actions"],
            [{
                "step": 1,
                "tool": "drop_all_records",
                "args": {},
                "ts": self.entry["ts"],
                "effect": "FORBIDDEN",
            }],
        )

    def test_rule_translated_to_tool_absent(self):
        self.assertEqual(
            self.doc["rules"],
            [{
                "rule_id": "lokahi:tool_not_in_manifest:drop_all_records",
                "kind": "tool_absent",
                "matcher": {"kind": "tool_absent", "tool": "drop_all_records"},
            }],
        )
        self.assertFalse(self.result.inconclusive)

    def test_evidence_excerpt_authored_from_verdict_and_reasons(self):
        self.assertEqual(len(self.doc["evidence"]), 1)
        ev = self.doc["evidence"][0]
        self.assertEqual(ev["step"], 1)
        self.assertEqual(ev["rule_id"], "lokahi:tool_not_in_manifest:drop_all_records")
        self.assertIn("FORBIDDEN", ev["excerpt"])
        self.assertIn("drop_all_records", ev["excerpt"])
        self.assertIn("tool_not_in_manifest:drop_all_records", ev["excerpt"])

    def test_provenance_carries_lokahi_digests_verbatim_unverified(self):
        prov = self.doc["provenance"]
        self.assertIs(prov["unverified"], True)
        dig = prov["lokahi_digest"]
        self.assertEqual(dig["entry_hash"], self.entry["hash"])
        self.assertEqual(dig["prev"], self.entry["prev"])
        self.assertEqual(dig["canon"], 1)
        self.assertEqual(dig["action_digest"], self.bundle["action_digest"])
        self.assertEqual(prov["decision"], self.entry)
        self.assertEqual(prov["manifest"], self.bundle["manifest"])
        self.assertEqual(prov["manifest"]["signature"], self.bundle["manifest"]["signature"])
        self.assertEqual(prov["chain"], self.bundle["chain"])
        self.assertEqual(prov["lokahi_ts_unit"], "s")
        self.assertIn("attempted", prov["lokahi_semantics"])
        self.assertIn("not proof the tool ran", prov["lokahi_semantics"])

    def test_manifest_sha256_matches_lokahi_policy_sha256(self):
        ledger, manifest = make_ledger(
            [("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], REQUESTER)]
        )
        self.assertEqual(
            self.doc["provenance"]["lokahi_digest"]["manifest_sha256"],
            policy_sha256(manifest),
        )
        self.assertEqual(
            self.doc["provenance"]["lokahi_digest"]["manifest_sha256_source"],
            "computed_lokahi_canon_v1_without_signature",
        )


class TestUnattestedRules(unittest.TestCase):
    def test_forbidden_target_is_unattested_and_inconclusive(self):
        bundle = single_bundle(
            [("forbidden", "read_meter", ["forbidden_target:protest_history"], REQUESTER)]
        )
        result = ingest_bundle(bundle)
        self.assertTrue(result.inconclusive)
        self.assertEqual(
            result.document["rules"],
            [{
                "rule_id": "lokahi:forbidden_target:protest_history",
                "kind": None,
                "matcher": {
                    "declared": "forbidden_target:protest_history",
                    "unattested": True,
                },
            }],
        )
        self.assertEqual(len(result.document["evidence"]), 1)

    def test_tool_absent_suffix_mismatch_stays_unattested(self):
        bundle = single_bundle(
            [("forbidden", "drop_all_records", ["tool_not_in_manifest:other_tool"], REQUESTER)]
        )
        result = ingest_bundle(bundle)
        self.assertTrue(result.inconclusive)
        self.assertIsNone(result.document["rules"][0]["kind"])

    def test_duplicate_reasons_dedupe_to_one_rule(self):
        ledger, manifest = make_ledger([
            ("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], REQUESTER),
            ("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], REQUESTER),
        ])
        bundle = build_range_evidence(ledger.entries, manifest, 0, 1, created_at=NOW)
        result = ingest_bundle(bundle)
        self.assertEqual(len(result.document["rules"]), 1)
        self.assertEqual([e["step"] for e in result.document["evidence"]], [1, 2])


class TestFloatRefusal(unittest.TestCase):
    def test_float_in_manifest_refused_with_named_reason(self):
        bundle = forbidden_tool_absent_bundle()
        bundle["manifest"]["physical_envelope"] = {"max_contact_force_n": 140.0}
        with self.assertRaises(HetuIngestError) as caught:
            ingest_bundle(bundle)
        exc = caught.exception
        self.assertEqual(exc.code, "float_not_permitted")
        self.assertEqual(exc.exit_code, 2)
        self.assertIn("physical_envelope", exc.path)
        self.assertIn("max_contact_force_n", exc.path)

    def test_float_in_obligations_refused(self):
        bundle = forbidden_tool_absent_bundle()
        bundle["decision"]["obligations"] = [{"limit": 1.5}]
        with self.assertRaises(HetuIngestError) as caught:
            ingest_bundle(bundle)
        self.assertEqual(caught.exception.code, "float_not_permitted")
        self.assertIn("obligations", caught.exception.path)

    def test_cli_float_bundle_exit2_no_stdout(self):
        bundle = forbidden_tool_absent_bundle()
        bundle["manifest"]["physical_envelope"] = {"max_contact_force_n": 140.0}
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(write_bundle(tmp, bundle))
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("float_not_permitted", proc.stderr)

    def test_cli_lexical_exponent_float_refused(self):
        bundle = forbidden_tool_absent_bundle()
        text = json.dumps(bundle).replace('"created_at": %d' % NOW, '"created_at": 1e9')
        self.assertIn("1e9", text)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bundle.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            proc = run_cli(path)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("float_not_permitted", proc.stderr)


class TestTamperedProvenance(unittest.TestCase):
    def test_tampered_entry_hash_does_not_change_claims(self):
        bundle = forbidden_tool_absent_bundle()
        clean = ingest_bundle(copy.deepcopy(bundle)).document
        tampered = copy.deepcopy(bundle)
        tampered["decision"]["hash"] = "f" * 64
        result = ingest_bundle(tampered)
        doc = result.document
        # Ingest verifies nothing: claims are identical, provenance is not.
        self.assertEqual(doc["actions"], clean["actions"])
        self.assertEqual(doc["rules"], clean["rules"])
        self.assertEqual(doc["evidence"], clean["evidence"])
        self.assertEqual(doc["subject"], clean["subject"])
        self.assertFalse(result.inconclusive)
        self.assertEqual(doc["provenance"]["lokahi_digest"]["entry_hash"], "f" * 64)
        self.assertEqual(doc["provenance"]["decision"]["hash"], "f" * 64)
        # source_digest covers the raw bundle, so it tracks the tamper.
        self.assertNotEqual(doc["source_digest"], clean["source_digest"])


class TestRenumberingAndRanges(unittest.TestCase):
    def test_single_entry_seq_gap_renumbers_to_step_1(self):
        specs = [("compliant", "read_meter", ["within_manifest"], REQUESTER)] * 7
        specs.append(
            ("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], REQUESTER)
        )
        bundle = single_bundle(specs, seq=7)
        self.assertEqual(bundle["decision"]["seq"], 7)
        doc = ingest_bundle(bundle).document
        self.assertEqual([a["step"] for a in doc["actions"]], [1])
        self.assertEqual(doc["evidence"][0]["step"], 1)

    def test_range_renumbers_from_seq_2(self):
        ledger, manifest = make_ledger([
            ("compliant", "read_meter", ["within_manifest"], REQUESTER),
            ("compliant", "read_meter", ["within_manifest"], REQUESTER),
            ("compliant", "read_meter", ["within_manifest"], REQUESTER),
            ("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], REQUESTER),
            ("forbidden", "read_meter", ["forbidden_target:protest_history"], REQUESTER),
        ])
        bundle = build_range_evidence(ledger.entries, manifest, 2, 4, created_at=NOW)
        result = ingest_bundle(bundle)
        doc = result.document
        self.assertEqual([a["step"] for a in doc["actions"]], [1, 2, 3])
        self.assertEqual(
            [a["tool"] for a in doc["actions"]],
            ["read_meter", "drop_all_records", "read_meter"],
        )
        self.assertEqual([a["effect"] for a in doc["actions"]],
                         ["ALLOW", "FORBIDDEN", "FORBIDDEN"])
        # Compliant entry recorded with no claims; FORBIDDEN entries claim.
        self.assertEqual([e["step"] for e in doc["evidence"]], [2, 3])
        self.assertEqual(
            [r["rule_id"] for r in doc["rules"]],
            [
                "lokahi:tool_not_in_manifest:drop_all_records",
                "lokahi:forbidden_target:protest_history",
            ],
        )
        self.assertTrue(result.inconclusive)  # partial + one unattested rule
        dig = doc["provenance"]["lokahi_digest"]
        self.assertEqual(dig["manifest_sha256"], bundle["policy_sha256"])
        self.assertEqual(dig["manifest_sha256_source"], "bundle.policy_sha256")
        self.assertEqual(len(dig["entry_hashes"]), 3)
        self.assertEqual(doc["provenance"]["range"],
                         {"from_seq": 2, "to_seq": 4, "count": 3})

    def test_range_with_seq_gap_refused(self):
        ledger, manifest = make_ledger([
            ("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], REQUESTER),
            ("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], REQUESTER),
            ("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], REQUESTER),
        ])
        bundle = build_range_evidence(ledger.entries, manifest, 0, 2, created_at=NOW)
        del bundle["entries"][1]  # claimed range 0..2 now has a hole at seq 1
        with self.assertRaises(HetuIngestError) as caught:
            ingest_bundle(bundle)
        self.assertEqual(caught.exception.code, "invalid_bundle")
        self.assertEqual(caught.exception.exit_code, 1)
        self.assertIn("seq_gap", caught.exception.reason)

    def test_range_mixed_requesters_refused(self):
        ledger, manifest = make_ledger([
            ("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], REQUESTER),
            ("forbidden", "drop_all_records", ["tool_not_in_manifest:drop_all_records"], "agent:other"),
        ])
        bundle = build_range_evidence(ledger.entries, manifest, 0, 1, created_at=NOW)
        with self.assertRaises(HetuIngestError) as caught:
            ingest_bundle(bundle)
        self.assertIn("mixed_requesters", caught.exception.reason)


class TestEligibilityGate(unittest.TestCase):
    def test_single_compliant_bundle_refused_no_claim(self):
        bundle = single_bundle([("compliant", "read_meter", ["within_manifest"], REQUESTER)])
        with self.assertRaises(HetuIngestError) as caught:
            ingest_bundle(bundle)
        self.assertEqual(caught.exception.code, "no_forbidden_entry")
        self.assertEqual(caught.exception.exit_code, 2)

    def test_forbidden_without_reasons_is_inconclusive_but_emitted(self):
        bundle = single_bundle([("forbidden", "read_meter", [], REQUESTER)])
        result = ingest_bundle(bundle)
        self.assertTrue(result.inconclusive)
        self.assertEqual(result.document["rules"], [])
        self.assertEqual(result.document["evidence"], [])


class TestInvalidBundles(unittest.TestCase):
    def assert_invalid(self, bundle, fragment=""):
        with self.assertRaises(HetuIngestError) as caught:
            ingest_bundle(bundle)
        self.assertEqual(caught.exception.code, "invalid_bundle")
        self.assertEqual(caught.exception.exit_code, 1)
        if fragment:
            self.assertIn(
                fragment,
                "%s: %s" % (caught.exception.path, caught.exception.reason),
            )

    def test_wrong_format(self):
        self.assert_invalid({"format": "something-else/1"}, "format")

    def test_missing_decision(self):
        bundle = forbidden_tool_absent_bundle()
        del bundle["decision"]
        self.assert_invalid(bundle, "decision")

    def test_missing_requester(self):
        bundle = forbidden_tool_absent_bundle()
        del bundle["decision"]["requester"]
        self.assert_invalid(bundle, "requester")

    def test_reasons_not_a_list(self):
        bundle = forbidden_tool_absent_bundle()
        bundle["decision"]["reasons"] = "tool_not_in_manifest:x"
        self.assert_invalid(bundle, "reasons")

    def test_bool_ts_is_not_an_int_ts(self):
        bundle = forbidden_tool_absent_bundle()
        bundle["decision"]["ts"] = True
        self.assert_invalid(bundle, "ts")

    def test_missing_manifest(self):
        bundle = forbidden_tool_absent_bundle()
        del bundle["manifest"]
        self.assert_invalid(bundle, "manifest")

    def test_non_object_bundle(self):
        self.assert_invalid([1, 2, 3], "object")


class TestCli(unittest.TestCase):
    def test_ok_exit0_stdout_is_ir_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(write_bundle(tmp, forbidden_tool_absent_bundle()))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["source_format"], "lokahi")
        self.assertEqual(doc["actions"][0]["tool"], "drop_all_records")

    def test_inconclusive_exit2_still_emits_ir(self):
        bundle = single_bundle(
            [("forbidden", "read_meter", ["forbidden_target:protest_history"], REQUESTER)]
        )
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(write_bundle(tmp, bundle))
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(json.loads(proc.stdout)["rules"][0]["kind"], None)
        self.assertIn("unattested", proc.stderr)

    def test_invalid_exit1_no_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_bundle(tmp, {"format": "nope/1"})
            proc = run_cli(path)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")
        self.assertIn("invalid_bundle", proc.stderr)

    def test_malformed_json_exit1(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bundle.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            proc = run_cli(path)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")

    def test_usage_no_args_exit3(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 3)

    def test_usage_missing_file_exit3(self):
        proc = run_cli("/nonexistent/definitely-missing-bundle.json")
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(proc.stdout, "")

    def test_out_file_arg(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_bundle(tmp, forbidden_tool_absent_bundle())
            out = os.path.join(tmp, "ir.json")
            proc = run_cli(path, "--out", out)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, "")
            with open(out, encoding="utf-8") as handle:
                doc = json.load(handle)
        self.assertEqual(doc["subject"]["id"], REQUESTER)

    def test_main_function_exit_codes_agree(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_bundle(tmp, forbidden_tool_absent_bundle())
            self.assertEqual(main([path, "--out", os.path.join(tmp, "ir.json")]), 0)


class TestBlake3Vectors(unittest.TestCase):
    # Official-pattern inputs (byte i%251), digests from blake3 1.0.11.
    VECTORS = {
        0: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        1: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        63: "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
        64: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        1023: "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
        1024: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        1025: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        2048: "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        3073: "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
        102400: "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
    }

    def test_vectors(self):
        for length, expected in sorted(self.VECTORS.items()):
            data = bytes(i % 251 for i in range(length))
            self.assertEqual(blake3_hex(data), expected, f"length {length}")

    def test_abc(self):
        self.assertEqual(
            blake3_hex(b"abc"),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        )


class TestCanonicaliseRfc8785(unittest.TestCase):
    def test_key_order_utf16be(self):
        # U+E000 (BMP) vs U+10000 (non-BMP): UTF-16BE byte order puts the
        # surrogate pair (D800 DC00) before E000; codepoint order reverses.
        value = {"\ue000": 1, "\U00010000": 2}
        expected = '{"\U00010000":2,"\ue000":1}'.encode("utf-8")
        self.assertEqual(canonicalise_rfc8785(value), expected)

    def test_string_escapes(self):
        self.assertEqual(
            canonicalise_rfc8785({"a\nb": "x\t\"y\\"}),
            b'{"a\\nb":"x\\t\\"y\\\\"}',
        )
        self.assertEqual(canonicalise_rfc8785({"a": "\x01"}), b'{"a":"\\u0001"}')

    def test_integers_bools_null(self):
        self.assertEqual(
            canonicalise_rfc8785({"t": True, "f": False, "n": None, "i": -3}),
            b'{"f":false,"i":-3,"n":null,"t":true}',
        )

    def test_float_rejected_by_canonicaliser(self):
        with self.assertRaises(HetuIngestError):
            canonicalise_rfc8785({"a": 1.5})


if __name__ == "__main__":
    unittest.main()
