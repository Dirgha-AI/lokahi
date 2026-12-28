#!/usr/bin/env python3
"""Packaging contract for the folded Dirgha Witness package (lokahi.witness)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

try:  # Python >= 3.11
    import tomllib
except ModuleNotFoundError:  # Python 3.10, via pytest's tomli dependency
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
WITNESS = TOOLS / "witness"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from witness import adapter  # noqa: E402
from witness.verifier import verify_witness as vw  # noqa: E402


class WitnessPackagingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    def test_witness_packages_declared(self):
        packages = self.pyproject["tool"]["setuptools"]["packages"]
        for name in (
            "lokahi.witness",
            "lokahi.witness.verifier",
            "lokahi.witness.ledger",
            "lokahi.witness.attestation",
            "lokahi.witness.ir",
            "lokahi.witness.ir.adapters",
            "lokahi.witness.policy",
            "lokahi.witness.monitor",
            "lokahi.witness.verdict",
            "lokahi.witness.conformance",
            "lokahi.witness.runner",
            "lokahi.witness.schemas",
            "lokahi.witness.cli",
        ):
            self.assertIn(name, packages)

    def test_witness_package_data_declared(self):
        data = self.pyproject["tool"]["setuptools"]["package-data"]
        self.assertIn("*.json", data["lokahi.witness.schemas"])
        self.assertIn("vectors/*.json", data["lokahi.witness.conformance"])
        self.assertIn("attestation_vectors/*.json", data["lokahi.witness.conformance"])
        self.assertIn("independent.mjs", data["lokahi.witness.verdict"])
        self.assertIn("witness_independent.mjs", data["lokahi.witness.verdict"])
        self.assertIn("json_primitives.mjs", data["lokahi.witness.verdict"])
        self.assertIn("vectors/*.json", data["lokahi.witness.verdict"])
        self.assertIn("Dockerfile", data["lokahi.witness.runner"])

    def test_witness_extra_and_console_script(self):
        extras = self.pyproject["project"]["optional-dependencies"]
        for dep in ("blake3", "cryptography", "jsonschema"):
            self.assertTrue(any(item.startswith(dep) for item in extras["witness"]), dep)
        self.assertEqual(
            self.pyproject["project"]["scripts"]["lokahi-witness"],
            "lokahi.witness.cli.main:main",
        )

    def test_data_files_exist(self):
        self.assertTrue((WITNESS / "schemas" / "witness.schema.json").is_file())
        self.assertTrue((WITNESS / "schemas" / "manifest.schema.json").is_file())
        self.assertTrue((WITNESS / "schemas" / "rotation-ceremony.schema.json").is_file())
        self.assertTrue((WITNESS / "verdict" / "independent.mjs").is_file())
        self.assertTrue((WITNESS / "verdict" / "witness_independent.mjs").is_file())
        self.assertTrue((WITNESS / "verdict" / "json_primitives.mjs").is_file())
        self.assertTrue((WITNESS / "verdict" / "vectors" / "verdict-vectors.json").is_file())
        self.assertEqual(len(list((WITNESS / "conformance" / "vectors").glob("*.json"))), 16)
        self.assertEqual(
            len(list((WITNESS / "conformance" / "attestation_vectors").glob("*.json"))), 47
        )

    def test_hetu_v1_schema_compatibility_kept(self):
        self.assertEqual(vw.SPEC_VERSION, "hetu-witness/1")
        self.assertEqual(adapter.WITNESS_SPEC, "hetu-witness/1")
        self.assertEqual(adapter.ADAPTER_SCHEMA, "dirgha.witness.v1")

    def test_no_subnet_or_settlement_code_folded(self):
        self.assertFalse((WITNESS / "subnet").exists())
        self.assertFalse((WITNESS / "ledger" / "settlement.py").exists())
        self.assertFalse((WITNESS / "ledger" / "challenge.py").exists())
        for path in WITNESS.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("from subnet", text, str(path))
            self.assertNotIn("import subnet", text, str(path))
            self.assertNotIn("settlement", path.name, str(path))


if __name__ == "__main__":
    unittest.main(verbosity=2)
