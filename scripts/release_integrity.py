#!/usr/bin/env python3
"""Fail-closed release integrity checks, using only the standard library.

This module validates that CycloneDX and SPDX inventories identify the exact
release being built, compares independent wheel/sdist rebuilds, and exports
Sigstore bundles *after* ``gh attestation verify`` has verified them. Signature
verification itself remains in GitHub CLI/Sigstore; this module only validates
and serializes the resulting report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

PROVENANCE_PREDICATE = "https://slsa.dev/provenance/v1"


class ReleaseIntegrityError(ValueError):
    """A release input is absent, ambiguous, malformed, or inconsistent."""


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReleaseIntegrityError(f"{field} must be a non-empty string")
    return value


def _object(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ReleaseIntegrityError(f"{field} must be an object")
    return value


def _list(value: Any, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise ReleaseIntegrityError(f"{field} must be an array")
    return value


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReleaseIntegrityError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ReleaseIntegrityError(f"non-finite JSON number {value!r}")


def load_json(path: str | Path) -> Any:
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ReleaseIntegrityError(f"cannot read JSON input {source}: {exc}") from exc
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except ReleaseIntegrityError:
        raise
    except json.JSONDecodeError as exc:
        raise ReleaseIntegrityError(f"malformed JSON input {source}: {exc}") from exc


def validate_cyclonedx(document: Any, expected_name: str, expected_version: str) -> dict[str, int | str]:
    """Validate the generated CycloneDX subset and its release-root identity."""

    root = _object(document, "CycloneDX document")
    if root.get("bomFormat") != "CycloneDX":
        raise ReleaseIntegrityError("CycloneDX bomFormat must be 'CycloneDX'")
    spec_version = _text(root.get("specVersion"), "CycloneDX specVersion")
    if spec_version not in {"1.3", "1.4", "1.5", "1.6", "1.7"}:
        raise ReleaseIntegrityError(f"unsupported CycloneDX specVersion {spec_version!r}")
    if type(root.get("version")) is not int or root["version"] < 1:
        raise ReleaseIntegrityError("CycloneDX document version must be a positive integer")
    metadata = _object(root.get("metadata"), "CycloneDX metadata")
    component = _object(metadata.get("component"), "CycloneDX metadata.component")
    if component.get("name") != expected_name or component.get("version") != expected_version:
        raise ReleaseIntegrityError(
            "CycloneDX release root must match "
            f"{expected_name!r} version {expected_version!r}; got "
            f"name={component.get('name')!r} version={component.get('version')!r}"
        )
    components = _list(root.get("components", []), "CycloneDX components")
    return {"name": expected_name, "version": expected_version, "specVersion": spec_version, "components": len(components)}


def validate_spdx(document: Any, expected_name: str, expected_version: str) -> dict[str, int | str]:
    """Validate the generated SPDX subset and the package described by the document."""

    root = _object(document, "SPDX document")
    spec_version = _text(root.get("spdxVersion"), "SPDX spdxVersion")
    if spec_version not in {"SPDX-2.2", "SPDX-2.3"}:
        raise ReleaseIntegrityError(f"unsupported SPDX version {spec_version!r}")
    if root.get("SPDXID") != "SPDXRef-DOCUMENT":
        raise ReleaseIntegrityError("SPDX document SPDXID must be 'SPDXRef-DOCUMENT'")
    _text(root.get("name"), "SPDX document name")
    namespace = _text(root.get("documentNamespace"), "SPDX documentNamespace")
    if any(character.isspace() for character in namespace) or "://" not in namespace:
        raise ReleaseIntegrityError("SPDX documentNamespace must be an absolute URI")
    if root.get("dataLicense") != "CC0-1.0":
        raise ReleaseIntegrityError("SPDX dataLicense must be 'CC0-1.0'")
    creation = _object(root.get("creationInfo"), "SPDX creationInfo")
    _text(creation.get("created"), "SPDX creationInfo.created")
    creators = _list(creation.get("creators"), "SPDX creationInfo.creators")
    if not creators:
        raise ReleaseIntegrityError("SPDX creationInfo.creators must not be empty")
    for creator in creators:
        _text(creator, "SPDX creator")

    relationships = _list(root.get("relationships"), "SPDX relationships")
    described = []
    for index, value in enumerate(relationships):
        relationship = _object(value, f"SPDX relationship {index}")
        if (
            relationship.get("spdxElementId") == "SPDXRef-DOCUMENT"
            and relationship.get("relationshipType") == "DESCRIBES"
        ):
            described.append(_text(relationship.get("relatedSpdxElement"), "SPDX DESCRIBES target"))
    if len(described) != 1:
        raise ReleaseIntegrityError(
            f"SPDX release root requires exactly one document DESCRIBES relationship; got {len(described)}"
        )

    packages = _list(root.get("packages"), "SPDX packages")
    matches = [
        _object(package, "SPDX package")
        for package in packages
        if isinstance(package, dict) and package.get("SPDXID") == described[0]
    ]
    if len(matches) != 1:
        raise ReleaseIntegrityError("SPDX release root must resolve to exactly one described package")
    package = matches[0]
    if package.get("name") != expected_name or package.get("versionInfo") != expected_version:
        raise ReleaseIntegrityError(
            "SPDX release root must match "
            f"{expected_name!r} version {expected_version!r}; got "
            f"name={package.get('name')!r} version={package.get('versionInfo')!r}"
        )
    files = _list(root.get("files", []), "SPDX files")
    return {
        "name": expected_name,
        "version": expected_version,
        "specVersion": spec_version,
        "packages": len(packages),
        "files": len(files),
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _single_wheel(root: Path) -> Path:
    wheels = sorted((root / "dist").glob("*.whl"))
    if len(wheels) != 1:
        raise ReleaseIntegrityError(f"expected exactly one wheel in {root / 'dist'}; found {len(wheels)}")
    return wheels[0]


def compare_distributions(first: str | Path, second: str | Path) -> dict[str, dict[str, str]]:
    """Require two independent builds to contain the same bytes and filenames."""

    first_root = Path(first)
    second_root = Path(second)
    first_wheel = _single_wheel(first_root)
    second_wheel = _single_wheel(second_root)
    if first_wheel.name != second_wheel.name:
        raise ReleaseIntegrityError(
            f"rebuilt wheel filenames differ: {first_wheel.name!r} != {second_wheel.name!r}"
        )
    first_sdist = first_root / "normalized.tar.gz"
    second_sdist = second_root / "normalized.tar.gz"
    for path in (first_sdist, second_sdist):
        if not path.is_file():
            raise ReleaseIntegrityError(f"missing normalized sdist {path}")

    artifacts = {
        "wheel": (first_wheel, second_wheel),
        "sdist": (first_sdist, second_sdist),
    }
    result: dict[str, dict[str, str]] = {}
    for name, (first_path, second_path) in artifacts.items():
        first_hash = _sha256(first_path)
        second_hash = _sha256(second_path)
        if first_hash != second_hash:
            raise ReleaseIntegrityError(
                f"reproducible build check failed for {name}: {first_hash} != {second_hash}"
            )
        result[name] = {"name": first_wheel.name if name == "wheel" else "normalized.tar.gz", "sha256": first_hash}
    return result


def extract_verified_bundles(report: Any, output: str | Path) -> int:
    """Write unique, already-verified Sigstore bundles as deterministic JSON Lines."""

    entries = _list(report, "attestation verification report")
    if not entries:
        raise ReleaseIntegrityError("no verified attestations in report")
    encoded: list[str] = []
    seen: set[str] = set()
    for index, value in enumerate(entries):
        entry = _object(value, f"verification report entry {index}")
        verification = _object(entry.get("verificationResult"), f"verificationResult {index}")
        statement = _object(verification.get("statement"), f"verified statement {index}")
        predicate = statement.get("predicateType")
        if predicate != PROVENANCE_PREDICATE:
            raise ReleaseIntegrityError(f"unexpected provenance predicate {predicate!r}")
        attestation = _object(entry.get("attestation"), f"attestation {index}")
        bundle = attestation.get("bundle")
        if not isinstance(bundle, dict) or not bundle:
            raise ReleaseIntegrityError(f"attestation bundle missing at report entry {index}")
        serialized = json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if serialized not in seen:
            seen.add(serialized)
            encoded.append(serialized)
    destination = Path(output)
    try:
        destination.write_text("\n".join(encoded) + "\n", encoding="utf-8", newline="\n")
    except OSError as exc:
        raise ReleaseIntegrityError(f"cannot write provenance bundle {destination}: {exc}") from exc
    return len(encoded)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    sbom = commands.add_parser("sbom", help="validate CycloneDX and SPDX release inventories")
    sbom.add_argument("cyclonedx", type=Path)
    sbom.add_argument("spdx", type=Path)
    sbom.add_argument("--name", required=True)
    sbom.add_argument("--version", required=True)

    compare = commands.add_parser("compare", help="compare two independently built distributions")
    compare.add_argument("first", type=Path)
    compare.add_argument("second", type=Path)

    provenance = commands.add_parser("extract-provenance", help="export bundles from a verified gh JSON report")
    provenance.add_argument("report", type=Path)
    provenance.add_argument("--out", required=True, type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "sbom":
            cyclonedx = validate_cyclonedx(load_json(args.cyclonedx), args.name, args.version)
            spdx = validate_spdx(load_json(args.spdx), args.name, args.version)
            print(
                f"CycloneDX {cyclonedx['specVersion']}: {args.name}=={args.version}, "
                f"{cyclonedx['components']} dependency component(s)"
            )
            print(
                f"SPDX {spdx['specVersion']}: {args.name}=={args.version}, "
                f"{spdx['packages']} package(s), {spdx['files']} file(s)"
            )
        elif args.command == "compare":
            result = compare_distributions(args.first, args.second)
            for name in ("wheel", "sdist"):
                print(f"reproducible {name}: {result[name]['name']} sha256={result[name]['sha256']}")
        elif args.command == "extract-provenance":
            count = extract_verified_bundles(load_json(args.report), args.out)
            print(f"exported {count} verified Sigstore bundle(s) to {args.out}")
        else:  # pragma: no cover - argparse enforces the command set.
            raise ReleaseIntegrityError(f"unknown command {args.command!r}")
    except ReleaseIntegrityError as exc:
        parser.exit(1, f"release integrity error: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
