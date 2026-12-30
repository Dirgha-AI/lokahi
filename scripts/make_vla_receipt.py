"""Build a signed rollout receipt, plus a tampered copy, for the receipt CI job.

`lokahi-vla-verify` is the only program an auditor runs, and its whole contract
is the exit code: 0 intact, 1 tampered, 2 cannot evaluate. A CI job that asserts
those numbers needs a receipt the gate actually produced, so this script drives
`LokahiVLAGate` over a fixed episode and writes both artefacts into one
directory:

    receipt.json    the intact receipt, signed by a freshly generated key
    tampered.json   the same document with its ledger root mutated

With ``--witness-bind`` it also writes the witness fold-in artefacts, signed by
a separate freshly generated Ed25519 key:

    witness-receipt.json    the receipt bound into a hetu-receipt/1 envelope
    witness-trust.json      a hetu-key-trust/1 store pinning the binding signer
    witness-tampered.json   the binding with its signed step_count mutated

It prints the rollout signing public key on stdout so the job can pin it.

Run it from the checkout with plain `python` — a source-tree import fallback
makes it work before `pip install -e .` as well as against an installed wheel:

    python scripts/make_vla_receipt.py out
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import time
from pathlib import Path


def _ensure_source_checkout_imports() -> None:
    """Make this checkout's `tools/` importable as `lokahi` before install.

    The wheel maps `tools/` to the `lokahi` package (see pyproject.toml). From a
    fresh checkout that mapping does not exist, so a plain
    `python scripts/make_vla_receipt.py out` would die with
    ModuleNotFoundError: lokahi. Load the same directory under the installed
    name, with a search path for its submodules, and let the package's own
    `__init__` expose the tools that import each other by bare module name.
    No wheel install and no PYTHONPATH shim required.
    """
    try:
        import lokahi  # noqa: F401
    except ModuleNotFoundError as exc:
        if exc.name != "lokahi":
            raise
    else:
        if hasattr(lokahi, "__path__"):
            return
        # A plain module named `lokahi` (tools/lokahi.py on PYTHONPATH) is not
        # the package the script imports from: replace it with the package.
        for name in [key for key in sys.modules if key == "lokahi" or key.startswith("lokahi.")]:
            del sys.modules[name]

    tools = Path(__file__).resolve().parents[1] / "tools"
    init = tools / "__init__.py"
    if not init.is_file():
        raise ImportError(f"Lokahi source package not found at {tools}")
    spec = importlib.util.spec_from_file_location(
        "lokahi", init, submodule_search_locations=[str(tools)]
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load Lokahi source package from {init}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["lokahi"] = module
    spec.loader.exec_module(module)


_ensure_source_checkout_imports()

from lokahi import CANON_JCS, digest
from lokahi.lokahi_consent import Ed25519Signer
from lokahi.vla.receipt_witness import bind_rollout_receipt, trust_document
from lokahi.vla.rollout_receipt import RolloutReceipt
from lokahi.vla.vla_gate import LokahiVLAGate

MS = 1_000_000
T0 = 1_000_000_000_000
WRENCH = {"force_n": 0.0, "torque_nm": 0.0}

MANIFEST = {
    "node": "robot:ci-receipt",
    "physical_envelope": {"max_contact_force_n": 10.0, "max_joint_torque_nm": 45.0},
    "physical_vla": {
        "max_action_age_ms": 150.0,
        "watchdog_timeout_ms": 500.0,
        "control_period_ms": 20.0,
        "workspace_aabb": [0.0, 0.0, 0.0, 1.0, 1.0, 1.0],
        "kinematic_limits": {"max_pos_delta_m": 0.25},
    },
}

# Three steps: two inside the 0.25 m per-step limit, one that jumps 0.40 m and is
# therefore clamped. A receipt of only clean passes would not exercise the
# clamped verdict in the chain.
PLAN = ((0.10, (0.12,)), (0.14, (0.16,)), (0.14, (0.20, 0.60)))


def _state(x):
    return {"ee_pos": [x, 0.10, 0.10], "ee_quat": [1.0, 0.0, 0.0, 0.0], "joint_pos": [0.0, 0.0]}


def _chunk(*xs):
    return [
        {"ee_pos": [x, 0.10, 0.10], "ee_quat": [1.0, 0.0, 0.0, 0.0], "duration_ms": 20.0}
        for x in xs
    ]


def _verified(_document):
    """The document below is this script's own fixture; signature binding is
    covered by tests/test_vla_gate.py and is not what this job measures."""
    return True


def build(signer):
    gate = LokahiVLAGate.from_manifest(MANIFEST, verifier=_verified)
    receipt = RolloutReceipt(
        "policy:ci-receipt", digest(CANON_JCS, MANIFEST), "sync", signer=signer
    )
    now = T0
    for robot_x, points in PLAN:
        now += 20 * MS
        obs = now - 5 * MS
        decision = gate.evaluate_step(obs, now, _state(robot_x), _chunk(*points), wrench=WRENCH)
        receipt.record_step(decision, obs, now)
    return receipt.to_dict()


def _fresh_signing_key() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    return private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    ).hex()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("outdir", help="directory to write receipt.json and tampered.json into")
    parser.add_argument(
        "--witness-bind",
        action="store_true",
        help="also write witness-receipt.json, witness-trust.json and witness-tampered.json",
    )
    args = parser.parse_args(argv)

    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)

    document = build(Ed25519Signer.generate())
    (out / "receipt.json").write_text(json.dumps(document, indent=2), encoding="utf-8")

    tampered = json.loads(json.dumps(document))
    root = tampered["ledger_root"]
    tampered["ledger_root"] = ("1" if root[0] == "0" else "0") + root[1:]
    (out / "tampered.json").write_text(json.dumps(tampered, indent=2), encoding="utf-8")

    if args.witness_bind:
        envelope = bind_rollout_receipt(document, _fresh_signing_key(), issued_at=int(time.time()))
        trust = trust_document(envelope["issuer"], not_before=0)
        (out / "witness-receipt.json").write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        (out / "witness-trust.json").write_text(json.dumps(trust, indent=2), encoding="utf-8")
        tampered_envelope = json.loads(json.dumps(envelope))
        tampered_envelope["body"]["step_count"] = int(tampered_envelope["body"]["step_count"]) + 1
        (out / "witness-tampered.json").write_text(json.dumps(tampered_envelope, indent=2), encoding="utf-8")

    print(document["signature"]["public_key"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
