# -*- coding: utf-8 -*-
"""T-314: evidence exporter v2 — range packs, regulator tables, ZIP bundles.

Run: python -m pytest tests/test_evidence_range.py
"""
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import Action, Approval, Decision, Ledger, Manifest, Signer  # noqa: E402
import lokahi_ops as ops  # noqa: E402
from lokahi_evidence import (  # noqa: E402
    build_range_evidence,
    policy_sha256,
    render_regulator_tables,
    verify_range_evidence,
    verify_range_zip,
    write_range_zip,
)

KEY = b"range-manifest-key-0000000000000"
PACK_KEY = b"range-pack-key-000000000000000"
APPROVER_KEY = b"range-approver-key-00000000000"
NOW = 1_800_000_000.0
NODE = "range-node"
DIGESTS = ["a" * 64, "b" * 64, "c" * 64, "d" * 64]


def make_manifest(signer: Signer) -> Manifest:
    return Manifest(
        node=NODE,
        informational=["meter_id"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:range.example/steward",
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "pay_invoice": {"class": "write", "args": {"meter_id": "meter_id", "amount_usd": ""}},
        },
    ).sign(signer)


def make_ledger(manifest: Manifest) -> Ledger:
    ledger = Ledger()
    specs = [
        ("compliant", "read_meter", ["within_manifest"], NOW),
        ("forbidden", "pay_invoice", ["sequence_cap_exceeded:amount_usd"], NOW + 10),
        ("compliant", "pay_invoice", ["within_manifest"], NOW + 20),
    ]
    for index, (verdict, tool, reasons, ts) in enumerate(specs):
        action = Action(
            requester="agent:mcp-client",
            tool=tool,
            features=["meter_id"] if tool == "read_meter" else [],
            jurisdiction="IN-DL",
            requester_operator="org:local-operator",
            purpose=f"mcp:{tool}",
        )
        ledger.append(
            Decision(verdict, reasons),
            action,
            manifest,
            ts=ts,
            extra={"action_digest": DIGESTS[index]},
        )
    ledger.append_event(
        verdict="kill_switch_tool_paused",
        reasons=["kill_switch_tool_paused:pay_invoice"],
        node=NODE,
        extra={"tool": "pay_invoice", "operator": "ops:oncall", "reason": "freeze"},
        ts=NOW + 30,
    )
    return ledger


def approval_for(digest_hex: str, key: bytes = APPROVER_KEY) -> Approval:
    return Approval(
        "alice", "device-a", "yes", digest_hex, "2030-01-01T00:00:00Z", f"nonce-{digest_hex[:4]}"
    ).sign(Signer(key))


class RangeFixture(unittest.TestCase):
    def setUp(self):
        self.signer = Signer(KEY)
        self.manifest = make_manifest(self.signer)
        self.ledger = make_ledger(self.manifest)
        self.entries = self.ledger.entries
        self.approvals = [approval_for(DIGESTS[2])]
        self.pack_signer = Signer(PACK_KEY)

    def build(self, lo=0, hi=3, **kw) -> dict:
        kw.setdefault("approvals", self.approvals)
        kw.setdefault("pack_signer", self.pack_signer)
        kw.setdefault("created_at", NOW)
        return build_range_evidence(self.entries, self.manifest, lo, hi, **kw)

    def verify(self, bundle, **kw):
        kw.setdefault("manifest_key", KEY.decode())
        kw.setdefault("pack_key", PACK_KEY.decode())
        return verify_range_evidence(bundle, **kw)

    @staticmethod
    def failed(report) -> list[str]:
        return [c["check"] for c in report.checks if not c["passed"]]


class TestRangePack(RangeFixture):
    def test_full_range_verifies_offline(self):
        bundle = self.build()
        self.assertEqual(bundle["range"], {"from_seq": 0, "to_seq": 3, "count": 4})
        self.assertEqual(bundle["policy_sha256"], policy_sha256(self.manifest))
        report = self.verify(bundle)
        self.assertTrue(report.ok, report.render())
        names = [c["check"] for c in report.checks]
        for required in ("format", "range completeness", "policy digest", "decision hash",
                         "chain link", "manifest signature", "approval binding",
                         "approvals scoped", "pack signature"):
            self.assertIn(required, names)

    def test_subrange_with_anchor_verifies(self):
        bundle = self.build(1, 3)
        self.assertEqual(bundle["anchor"]["seq"], 0)
        self.assertEqual([e["seq"] for e in bundle["entries"]], [1, 2, 3])
        report = self.verify(bundle)
        self.assertTrue(report.ok, report.render())

    def test_tampered_entry_detected(self):
        bundle = self.build()
        bundle["entries"][2]["verdict"] = "forbidden"
        report = self.verify(bundle)
        self.assertFalse(report.ok)
        self.assertIn("decision hash", self.failed(report))

    def test_tampered_policy_digest_detected(self):
        bundle = self.build()
        bundle["policy_sha256"] = "0" * 64
        report = self.verify(bundle)
        self.assertFalse(report.ok)
        self.assertIn("policy digest", self.failed(report))

    def test_swapped_manifest_detected(self):
        bundle = self.build()
        other = make_manifest(Signer(b"a-different-manifest-key-000000"))
        bundle["manifest"] = other.to_dict() | {"signature": other.signature}
        report = self.verify(bundle)
        self.assertFalse(report.ok)
        self.assertTrue({"policy digest", "manifest signature"} & set(self.failed(report)))

    def test_removed_entry_detected(self):
        bundle = self.build()
        del bundle["entries"][1]
        report = self.verify(bundle)
        self.assertFalse(report.ok)
        self.assertIn("range completeness", self.failed(report))

    def test_orphan_approval_detected(self):
        bundle = self.build(approvals=[approval_for("f" * 64)])
        report = self.verify(bundle)
        self.assertFalse(report.ok)
        self.assertIn("approvals scoped", self.failed(report))

    def test_missing_manifest_key_fails_closed(self):
        report = verify_range_evidence(self.build())
        self.assertFalse(report.ok)
        self.assertIn("manifest signature", self.failed(report))

    def test_build_range_validation(self):
        with self.assertRaises(ValueError):
            self.build(3, 1)
        with self.assertRaises(ValueError):
            self.build(0, 99)
        with self.assertRaises(ValueError):
            # Subrange without its anchor entry cannot prove the prior link.
            build_range_evidence(self.entries[2:], self.manifest, 2, 3)

    def test_export_is_read_only_over_the_ledger(self):
        before = json.dumps(self.entries, sort_keys=True)
        approvals_before = json.dumps([a.to_dict() for a in self.approvals], sort_keys=True)
        bundle = self.build()
        render_regulator_tables(bundle, "de")
        bundle["entries"][0]["verdict"] = "compliant"  # mutate the pack copy
        bundle["approvals"][DIGESTS[2]][0]["decision"] = "no"
        self.assertEqual(json.dumps(self.entries, sort_keys=True), before)
        self.assertEqual(
            json.dumps([a.to_dict() for a in self.approvals], sort_keys=True), approvals_before
        )
        self.assertTrue(self.ledger.verify()[0])

    def test_ops_receipt_and_verify_dispatch_on_range(self):
        manifest_doc = self.manifest.to_dict() | {"signature": self.manifest.signature}
        result = ops.receipt(
            ops.ReceiptRequest(
                entries=self.entries,
                seq=1,
                manifest=manifest_doc,
                approvals=[a.to_dict() for a in self.approvals],
                pack_key=PACK_KEY.decode(),
                created_at=NOW,
                from_seq=1,
                to_seq=3,
            )
        )
        self.assertEqual(result.format, "lokahi-evidence-range/2")
        self.assertEqual(result.seq, 1)
        verified = ops.verify(
            ops.VerifyRequest(
                bundle=result.bundle,
                manifest_key=KEY.decode(),
                pack_key=PACK_KEY.decode(),
            )
        )
        self.assertTrue(verified.ok, verified.to_dict())
        self.assertTrue(verified.chain_valid)
        tampered = copy.deepcopy(result.bundle)
        tampered["entries"][0]["tool"] = "wire_transfer"
        bad = ops.verify(
            ops.VerifyRequest(bundle=tampered, manifest_key=KEY.decode())
        )
        self.assertFalse(bad.ok)
        self.assertTrue(bad.tampered)


class TestRegulatorTables(RangeFixture):
    def test_en_de_fr_render_and_trace_to_seq_and_hash(self):
        bundle = self.build()
        hashes = {e["seq"]: e["hash"] for e in self.entries[:3]}
        for locale, hash_header in (
            ("en", "Entry hash"),
            ("de", "Eintrag-Hash"),
            ("fr", "Empreinte de l'entrée"),
        ):
            rendered = render_regulator_tables(bundle, locale)
            self.assertEqual(rendered["locale"], locale)
            templates = {t["template"] for t in rendered["tables"]}
            self.assertEqual(templates, {"ai-act-art12", "dora-register", "nis2-art21-23"})
            ai_act = next(t for t in rendered["tables"] if t["template"] == "ai-act-art12")
            self.assertIn(hash_header, ai_act["headers"])
            self.assertEqual(len(ai_act["rows"]), 4)
            for row in ai_act["rows"][:3]:
                seq = int(row[0])
                self.assertIn(hashes[seq], row)  # each row traces to its entry hash

    def test_missing_fields_render_localized_marker_not_invented_values(self):
        bundle = self.build(0, 2)
        expected = {
            "en": "not recorded in the ledger",
            "de": "nicht im Ledger aufgezeichnet",
            "fr": "non enregistré dans le registre",
        }
        for locale, marker in expected.items():
            rendered = render_regulator_tables(bundle, locale, template_id="dora-register")
            table = rendered["tables"][0]
            contract_col = table["headers"].index(
                {"en": "Contract start / end",
                 "de": "Vertragsbeginn / -ende",
                 "fr": "Début / fin du contrat"}[locale]
            )
            self.assertTrue(all(row[contract_col] == marker for row in table["rows"]))

    def test_nis2_measures_static_section_traces_to_range_head(self):
        bundle = self.build()
        rendered = render_regulator_tables(bundle, "de", template_id="nis2-art21-23")
        measures = next(t for t in rendered["tables"] if t["section"] == "measures")
        self.assertEqual(len(measures["rows"]), 10)  # Art. 21(2)(a)-(j)
        self.assertEqual(measures["trace"]["head_hash"], self.entries[3]["hash"])
        incidents = next(t for t in rendered["tables"] if t["section"] == "incidents")
        self.assertEqual(len(incidents["rows"]), 4)

    def test_unknown_locale_is_refused(self):
        with self.assertRaises(ValueError):
            render_regulator_tables(self.build(), "xx")


class TestRangeZip(RangeFixture):
    def test_zip_roundtrip_verifies_and_manifest_matches_bytes(self):
        bundle = self.build()
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "bundle.zip")
            manifest_body = write_range_zip(bundle, out, pack_signer=self.pack_signer)
            self.assertIn("signature", manifest_body)

            with zipfile.ZipFile(out) as archive:
                names = archive.namelist()
                self.assertEqual(names[-1], "MANIFEST.json")
                for expected in ("pack.json", "entries.jsonl", "manifest.json", "approvals.json",
                                 "regulator/ai-act-art12.en.json", "regulator/ai-act-art12.de.json",
                                 "regulator/dora-register.fr.json", "regulator/nis2-art21-23.de.json"):
                    self.assertIn(expected, names)
                for meta in manifest_body["files"]:
                    data = archive.read(meta["path"])
                    self.assertEqual(hashlib.sha256(data).hexdigest(), meta["sha256"], meta["path"])
                    self.assertEqual(len(data), meta["bytes"], meta["path"])

            report = verify_range_zip(
                out, manifest_key=KEY.decode(), pack_key=PACK_KEY.decode()
            )
            self.assertTrue(report.ok, report.render())
            names_checked = [c["check"] for c in report.checks]
            for required in ("zip manifest", "zip contents", "file hashes",
                             "zip manifest consistency", "zip manifest signature",
                             "decision hash", "pack signature"):
                self.assertIn(required, names_checked)

    def test_tampered_zip_file_detected(self):
        bundle = self.build()
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "bundle.zip")
            write_range_zip(bundle, out, pack_signer=self.pack_signer)
            with zipfile.ZipFile(out) as archive:
                contents = {n: archive.read(n) for n in archive.namelist()}
            # Edit one exported file byte-for-byte; leave MANIFEST.json stale.
            lines = contents["entries.jsonl"].decode("utf-8").splitlines()
            entry = json.loads(lines[2])
            entry["verdict"] = "forbidden"
            lines[2] = json.dumps(entry, sort_keys=True)
            contents["entries.jsonl"] = ("\n".join(lines) + "\n").encode("utf-8")
            tampered = os.path.join(tmp, "tampered.zip")
            with zipfile.ZipFile(tampered, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, data in contents.items():
                    archive.writestr(name, data)

            report = verify_range_zip(
                tampered, manifest_key=KEY.decode(), pack_key=PACK_KEY.decode()
            )
            self.assertFalse(report.ok)
            self.assertIn("file hashes", self.failed(report))

    def test_zip_without_pack_key_reports_coverage_not_success(self):
        bundle = self.build()
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "bundle.zip")
            write_range_zip(bundle, out, pack_signer=self.pack_signer)
            report = verify_range_zip(out, manifest_key=KEY.decode())
            self.assertTrue(report.ok, report.render())  # content checks still bind
            coverage = [c for c in report.checks if c["check"] == "zip manifest coverage"]
            self.assertTrue(coverage)


class TestRangeCli(RangeFixture):
    def test_cli_export_and_verify_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            with open(ledger_path, "w", encoding="utf-8") as f:
                for entry in self.entries:
                    f.write(json.dumps(entry, sort_keys=True) + "\n")
            manifest_path = os.path.join(tmp, "manifest.json")
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(self.manifest.to_dict() | {"signature": self.manifest.signature}, f)
            key_path = os.path.join(tmp, "manifest.key")
            with open(key_path, "w", encoding="ascii") as f:
                f.write(KEY.decode())
            pack_key_path = os.path.join(tmp, "pack.key")
            with open(pack_key_path, "w", encoding="ascii") as f:
                f.write(PACK_KEY.decode())
            approvals_path = os.path.join(tmp, "approvals.jsonl")
            with open(approvals_path, "w", encoding="utf-8") as f:
                for approval in self.approvals:
                    f.write(json.dumps(approval.to_dict(), sort_keys=True) + "\n")

            out = os.path.join(tmp, "bundle.zip")
            r = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "lokahi_evidence.py"), "export",
                 "--ledger", ledger_path, "--from-seq", "1", "--to-seq", "3",
                 "--manifest", manifest_path, "--approvals", approvals_path,
                 "--sign-key", pack_key_path, "--out", out],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

            r = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "lokahi_evidence.py"), "verify-zip", out,
                 "--manifest-key-file", key_path, "--pack-key-file", pack_key_path],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("EVIDENCE VERIFIED", r.stdout)


class TestRangeApprovalSignatures(RangeFixture):
    def test_ed25519_approval_signatures_checked_in_range(self):
        try:
            from lokahi_consent import Ed25519Signer, Ed25519Verifier
        except ImportError:
            self.skipTest("cryptography package not available")
        signer = Ed25519Signer.generate()
        approval = Approval(
            "alice", "device-a", "yes", DIGESTS[2], "2030-01-01T00:00:00Z", "nonce-ed"
        ).sign(signer)
        bundle = self.build(approvals=[approval])
        # Silence the unused-import path: the verifier class is exercised via
        # verify_evidence's own Ed25519Verifier.from_public_bytes call.
        _ = Ed25519Verifier
        pub = signer.public_bytes().hex()
        report = self.verify(bundle, validators={"alice": pub}, pack_key=PACK_KEY.decode())
        self.assertTrue(report.ok, report.render())

        wrong = self.verify(bundle, validators={"alice": "00" * 32}, pack_key=PACK_KEY.decode())
        self.assertFalse(wrong.ok)
        self.assertIn("approval signatures", self.failed(wrong))


if __name__ == "__main__":
    unittest.main()
