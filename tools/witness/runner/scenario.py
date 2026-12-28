#!/usr/bin/env python3
"""Recorded-scenario loader and witness builder for the replay runner.

Extracted from the archive-only subnet serve layer so the replay runner has no
dependency on subnet code. A scenario is the recorded trace, the held manifest,
the reproduction recipe, the boundary claim and the claim itself; the builder
assembles the unsigned ``hetu-witness/1`` body that the runner signs.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from ..verifier.verify_witness import SPEC_VERSION, witness_digest

SCENARIO_KEYS = ("manifest", "reproduction", "trace", "boundary", "claim")


class ScenarioError(ValueError):
    """The scenario file cannot be turned into a witness."""


def manifest_digest(manifest: Mapping[str, Any]) -> str:
    """BLAKE3 of the canonical manifest (``signature`` member excluded)."""
    return witness_digest(manifest).hex()


def load_scenario(path: Path) -> dict:
    payload = json.loads(path.read_text(encoding="utf-8"))
    missing = [key for key in SCENARIO_KEYS if key not in payload]
    if missing:
        raise ScenarioError("%s is missing %s" % (path, ", ".join(missing)))
    return payload


def build_witness(
    scenario: Mapping[str, Any],
    *,
    netuid: int,
    epoch: int,
    hotkey: str,
) -> dict:
    """Assemble the unsigned witness body; the caller signs it afterwards."""
    manifest = dict(scenario["manifest"])
    if "policy_digest" not in manifest:
        raise ScenarioError(
            "manifest.policy_digest is required: the witness must bind to exactly "
            "one signed manifest, and the validator will recompute it"
        )
    manifest_binding = {
        key: manifest[key]
        for key in ("policy_id", "policy_digest", "issuer_hotkey", "nonce")
        if key in manifest
    }
    return {
        "spec_version": SPEC_VERSION,
        "netuid": int(netuid),
        "epoch": int(epoch),
        "manifest": manifest_binding,
        "reproduction": dict(scenario["reproduction"]),
        "trace": list(scenario["trace"]),
        "boundary": dict(scenario["boundary"]),
        "claim": dict(scenario["claim"]),
        "miner": {"hotkey": hotkey},
    }
