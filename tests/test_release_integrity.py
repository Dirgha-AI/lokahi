"""Executable checks for the release SBOM and provenance helpers.

The workflow wiring is asserted in test_doc_claims.py. These tests exercise the
standard-library implementation with malformed inputs and hash mismatches, so a
green release gate cannot be reduced to matching strings in YAML.
"""

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import release_integrity  # noqa: E402


def _cyclonedx(name="lokahi", version="1.3.4"):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000000",
        "metadata": {
            "component": {
                "bom-ref": "release-root",
                "type": "application",
                "name": name,
                "version": version,
            }
        },
        "components": [],
    }


def _spdx(name="lokahi", version="1.3.4"):
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": "https://example.invalid/lokahi/release",
        "dataLicense": "CC0-1.0",
        "creationInfo": {"created": "2026-12-30T00:00:00Z", "creators": ["Tool: syft-test"]},
        "packages": [
            {
                "SPDXID": "SPDXRef-DocumentRoot-Directory-lokahi",
                "name": name,
                "versionInfo": version,
            }
        ],
        "files": [],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relatedSpdxElement": "SPDXRef-DocumentRoot-Directory-lokahi",
                "relationshipType": "DESCRIBES",
            }
        ],
    }


def test_cyclonedx_must_identify_the_release_root():
    release_integrity.validate_cyclonedx(_cyclonedx(), "lokahi", "1.3.4")
    for name, version in ((".", "1.3.4"), ("lokahi", None), ("other", "1.3.4")):
        with pytest.raises(release_integrity.ReleaseIntegrityError, match="CycloneDX release root"):
            release_integrity.validate_cyclonedx(_cyclonedx(name, version), "lokahi", "1.3.4")


def test_spdx_described_package_must_identify_the_release_root():
    release_integrity.validate_spdx(_spdx(), "lokahi", "1.3.4")
    for name, version in ((".", "1.3.4"), ("lokahi", None), ("other", "1.3.4")):
        with pytest.raises(release_integrity.ReleaseIntegrityError, match="SPDX release root"):
            release_integrity.validate_spdx(_spdx(name, version), "lokahi", "1.3.4")


def test_spdx_cannot_hide_the_release_identity_in_a_dependency():
    document = _spdx(name=".", version=None)
    document["packages"].append({"SPDXID": "SPDXRef-Package-lokahi", "name": "lokahi", "versionInfo": "1.3.4"})
    with pytest.raises(release_integrity.ReleaseIntegrityError, match="SPDX release root"):
        release_integrity.validate_spdx(document, "lokahi", "1.3.4")


def test_compare_distributions_requires_matching_single_artifacts(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    (first / "dist").mkdir(parents=True)
    (second / "dist").mkdir(parents=True)
    wheel = b"deterministic wheel bytes"
    sdist = b"deterministic sdist bytes"
    for root in (first, second):
        (root / "dist" / "lokahi-1.3.4-py3-none-any.whl").write_bytes(wheel)
        (root / "normalized.tar.gz").write_bytes(sdist)

    digest = hashlib.sha256(wheel).hexdigest()
    result = release_integrity.compare_distributions(first, second)
    assert result["wheel"]["sha256"] == digest
    assert result["sdist"]["sha256"] == hashlib.sha256(sdist).hexdigest()

    (second / "dist" / "lokahi-1.3.4-py3-none-any.whl").write_bytes(b"different")
    with pytest.raises(release_integrity.ReleaseIntegrityError, match="reproducible build check failed for wheel"):
        release_integrity.compare_distributions(first, second)


def test_compare_distributions_refuses_missing_or_ambiguous_outputs(tmp_path):
    first = tmp_path / "first"
    second = tmp_path / "second"
    (first / "dist").mkdir(parents=True)
    (second / "dist").mkdir(parents=True)
    for root in (first, second):
        (root / "normalized.tar.gz").write_bytes(b"sdist")
    with pytest.raises(release_integrity.ReleaseIntegrityError, match="expected exactly one wheel"):
        release_integrity.compare_distributions(first, second)

    name = "lokahi-1.3.4-py3-none-any.whl"
    (first / "dist" / name).write_bytes(b"one")
    (first / "dist" / "other.whl").write_bytes(b"two")
    (second / "dist" / name).write_bytes(b"one")
    with pytest.raises(release_integrity.ReleaseIntegrityError, match="expected exactly one wheel"):
        release_integrity.compare_distributions(first, second)


def _verified_report(bundle):
    return [{
        "attestation": {"bundle": bundle},
        "verificationResult": {
            "statement": {
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{"name": "SHA256SUMS", "digest": {"sha256": "ab" * 32}}],
            }
        },
    }]


def test_extract_provenance_writes_only_verified_bundles(tmp_path):
    bundle = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "dsseEnvelope": {"signature": "signed"}}
    report = _verified_report(bundle) + _verified_report(bundle)
    output = tmp_path / "lokahi.intoto.jsonl"
    count = release_integrity.extract_verified_bundles(report, output)
    assert count == 1
    lines = output.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0]) == bundle
    assert "verificationResult" not in lines[0]


def test_extract_provenance_refuses_empty_malformed_or_wrong_predicate_reports(tmp_path):
    output = tmp_path / "lokahi.intoto.jsonl"
    with pytest.raises(release_integrity.ReleaseIntegrityError, match="no verified attestations"):
        release_integrity.extract_verified_bundles([], output)

    wrong = _verified_report({"dsseEnvelope": {"signature": "signed"}})
    wrong[0]["verificationResult"]["statement"]["predicateType"] = "https://example.invalid/other"
    with pytest.raises(release_integrity.ReleaseIntegrityError, match="unexpected provenance predicate"):
        release_integrity.extract_verified_bundles(wrong, output)

    malformed = [{"attestation": {}, "verificationResult": wrong[0]["verificationResult"]}]
    malformed[0]["verificationResult"]["statement"]["predicateType"] = "https://slsa.dev/provenance/v1"
    with pytest.raises(release_integrity.ReleaseIntegrityError, match="attestation bundle missing"):
        release_integrity.extract_verified_bundles(malformed, output)


def test_json_loader_rejects_duplicate_keys(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"bomFormat":"CycloneDX","bomFormat":"not-cyclonedx"}', encoding="utf-8")
    with pytest.raises(release_integrity.ReleaseIntegrityError, match="duplicate JSON key"):
        release_integrity.load_json(path)
