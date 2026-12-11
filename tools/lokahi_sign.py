# -*- coding: utf-8 -*-
"""Create keys and sign Lokahi manifests (v1.0).

    # HMAC-SHA256 (v0.1.4, backward compatible)
    python tools/lokahi_sign.py keygen --out manifest.key
    python tools/lokahi_sign.py manifest --key-file manifest.key \
        --in manifest.unsigned.json --out manifest.json

    # Ed25519 public-key signatures (v1.0, recommended)
    python tools/lokahi_sign.py keygen --ed25519 --out manifest.key
    python tools/lokahi_sign.py manifest --key-file manifest.key \
        --in manifest.unsigned.json --out manifest.json

    # Threshold validator keys (m-of-n consent): EACH validator generates
    # their own key locally (FROST Phase 0, FROST-DESIGN-2026-12-11.md §4.1;
    # the old core `keygen --threshold` minted every validator's private key
    # in one process). Only the public key (the `.pub` file) is shared.
    python tools/lokahi_sign.py keygen --validator --operator validator:0 \
        --out validator0.key
    # ... each validator:1, validator:2 does the same on their own device ...
    # The manifest steward then assembles the gate's registry from the
    # public keys alone (existing approvers.json format):
    python tools/lokahi_sign.py register-validators --threshold 2 --n 3 \
        --out approvers.json \
        --pubkey validator:0=validator0.key.pub \
        --pubkey validator:1=validator1.key.pub \
        --pubkey validator:2=validator2.key.pub
    # The old one-process mass-mint (`keygen --threshold … --out-dir`) has
    # been removed entirely (FROST Phase 0 §4.1: replace, not demote): it
    # now always refuses, with no demo exception in this CLI. Tests and
    # demos generate key material in-process instead of via this command.

Keys are 32 random bytes written as hex. v0.1.4 signs with an HMAC-SHA256
stand-in, so whoever verifies a signature also needs the key: keep key files
private and give the gateway only the keys it must check.

Ed25519 keys use the `cryptography` package. The gate holds only public keys,
so no single party can forge validator approvals.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from typing import Optional

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

from lokahi import Manifest, Signer, load_key, validate_tool_policy  # noqa: E402

# Ed25519 (soft dependency via `cryptography`)
try:  # noqa: E402
    from lokahi_consent import Ed25519Signer  # noqa: E402

    _ED25519_AVAILABLE = True
except ImportError:  # pragma: no cover
    Ed25519Signer = None  # type: ignore
    _ED25519_AVAILABLE = False


def _approvers_config(threshold_m, n, validators, group=None):
    config: dict = {
        "threshold": {"m": threshold_m, "n": n},
        "validators": dict(validators),
    }
    if group:
        config["groups"] = {group: sorted(validators.keys())}
    return config


def _write_approvers(path: str, config: dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, sort_keys=True)
        f.write("\n")


def generate_validator_key(operator: str, out: str, force: bool = False) -> int:
    """Generate ONE validator's Ed25519 keypair, on that validator's device.

    FROST Phase 0 (FROST-DESIGN-2026-12-11.md §4.1): the private key never
    leaves this invocation. Written in the existing manifest key format
    (``ed25519:<64 hex seed>``, 0600) plus ``<out>.pub`` with the bare hex
    public key -- the only part a validator shares for registration.
    """
    if not operator or operator != operator.strip():
        print("lokahi: --operator must be a non-empty operator id", file=sys.stderr)
        return 2
    if not _ED25519_AVAILABLE:
        print(
            "lokahi: validator keys require the 'cryptography' package",
            file=sys.stderr,
        )
        return 2
    if not out:
        print("lokahi: --out is required with --validator", file=sys.stderr)
        return 2
    signer = Ed25519Signer.generate()
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    try:
        fd = os.open(out, flags, 0o600)
    except FileExistsError:
        print(f"lokahi: {out} already exists; use --force to replace it", file=sys.stderr)
        return 2
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write("ed25519:" + signer.private_bytes().hex() + "\n")
    pub_path = out + ".pub"
    try:
        fd = os.open(pub_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    except OSError:
        pass
    else:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(signer.public_bytes().hex() + "\n")
    print(f"wrote Ed25519 validator key for {operator} to {out} (keep it private, on this device only)")
    print(f"public key ({operator}): {signer.public_bytes().hex()}")
    print(f"share only {pub_path} for registration (register-validators); never share {out}")
    return 0


def register_validators(pubkeys: dict, m: int, n: int, out_path: str, group: Optional[str] = None) -> int:
    """Assemble approvers.json from validators' PUBLIC keys (existing format).

    The steward runs this with only ``.pub`` material present; no private
    key is read. Requires exactly ``n`` distinct operators with distinct
    public keys -- a duplicate key under two ids would let one device
    count as two disjoint validators.
    """
    if m < 1 or n < m:
        print("lokahi: require 1 <= threshold m <= n", file=sys.stderr)
        return 2
    if group is not None and not group.strip():
        print("lokahi: --group cannot be empty", file=sys.stderr)
        return 2
    if len(pubkeys) != n:
        print(f"lokahi: registration needs exactly n={n} public keys, got {len(pubkeys)}", file=sys.stderr)
        return 2
    normalized = {}
    for operator, pub_hex in pubkeys.items():
        if not isinstance(operator, str) or not operator or operator != operator.strip():
            print("lokahi: operator ids must be non-empty strings", file=sys.stderr)
            return 2
        try:
            raw = bytes.fromhex(str(pub_hex).strip())
        except ValueError:
            print(f"lokahi: public key for {operator} is not hex", file=sys.stderr)
            return 2
        if len(raw) != 32:
            print(f"lokahi: public key for {operator} must be 32 bytes", file=sys.stderr)
            return 2
        normalized[operator] = raw.hex()
    if len(set(normalized.values())) != len(normalized):
        print("lokahi: duplicate public key under two operator ids; each validator needs their own key", file=sys.stderr)
        return 2
    _write_approvers(out_path, _approvers_config(m, n, normalized, group=group))
    print(f"wrote registry (m={m}, n={n}) to {out_path}")
    return 0


def keygen(
    out: str,
    force: bool = False,
    ed25519: bool = False,
    threshold: Optional[int] = None,
    n: Optional[int] = None,
    out_dir: Optional[str] = None,
    group: Optional[str] = None,
    validator: bool = False,
    operator: Optional[str] = None,
    demo_only: bool = False,
) -> int:
    """Generate key file(s).

    --validator --operator id --out file: ONE validator generates their own
    key locally; only the .pub file is shared (FROST Phase 0).
    --ed25519: single Ed25519 manifest signing key.
    --threshold m --n n --out-dir dir: DEMO-ONLY mass-mint (refuses without
    --demo-only; see below).
    --group name: include a matching consent group in approvers.json.
    """
    if validator:
        if threshold is not None or n is not None:
            print("lokahi: --validator is one operator's own keygen; do not combine with --threshold/--n", file=sys.stderr)
            return 2
        if operator is None:
            print("lokahi: --operator is required with --validator", file=sys.stderr)
            return 2
        return generate_validator_key(operator, out or "", force=force)
    if ed25519:
        if not _ED25519_AVAILABLE:
            print(
                "lokahi: Ed25519 requires the 'cryptography' package; "
                "install it or use HMAC-SHA256 (default)",
                file=sys.stderr,
            )
            return 2
        if not out:
            print("lokahi: --out is required with --ed25519", file=sys.stderr)
            return 2
        signer = Ed25519Signer.generate()
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
        try:
            fd = os.open(out, flags, 0o600)
        except FileExistsError:
            print(f"lokahi: {out} already exists; use --force to replace it", file=sys.stderr)
            return 2
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write("ed25519:" + signer.private_bytes().hex() + "\n")
        # Also write the public key alongside.
        pub_path = out + ".pub"
        try:
            fd = os.open(pub_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        except OSError:
            pass
        else:
            with os.fdopen(fd, "w", encoding="ascii") as f:
                f.write(signer.public_bytes().hex() + "\n")
        print(f"wrote Ed25519 manifest signing key to {out}")
        print(f"wrote Ed25519 public key to {pub_path}")
        print("Keep the private key private; distribute the public key to verifiers.")
        return 0

    if threshold is not None or n is not None:
        if threshold is None or n is None:
            print("lokahi: --threshold and --n must both be provided", file=sys.stderr)
            return 2
        if threshold < 1 or n < threshold:
            print("lokahi: require 1 <= threshold <= n", file=sys.stderr)
            return 2
        if group is not None and not group.strip():
            print("lokahi: --group cannot be empty", file=sys.stderr)
            return 2
        if not _ED25519_AVAILABLE:
            print(
                "lokahi: threshold keys require the 'cryptography' package",
                file=sys.stderr,
            )
            return 2
        if not out_dir:
            print("lokahi: --out-dir is required with --threshold/--n", file=sys.stderr)
            return 2
        if group and not group.strip():
            print("lokahi: --group cannot be empty", file=sys.stderr)
            return 2
        # FROST Phase 0 demotion (FROST-DESIGN-2026-12-11.md §1.1/§4.1): the
        # mass-mint below puts every validator's private key in ONE process.
        # It survives only as an explicitly labelled demo mode, and never in
        # a production context. Production flow: each validator runs
        # `keygen --validator` on their own device and shares only the .pub.
        if not demo_only:
            print(
                "lokahi: refusing to mint all validator keys in one process. "
                "Each validator must generate their own key locally "
                "(keygen --validator --operator <id> --out <keyfile>) and share "
                "only the public key; assemble approvers.json with "
                "register-validators. Pass --demo-only only for local demo/test "
                "key material.",
                file=sys.stderr,
            )
            return 2
        if _in_production_context():
            print(
                "lokahi: refusing demo-only mass-mint in a production context "
                "(LOKAHI_ENV=production / LOKAHI_PRODUCTION set). Validators "
                "must self-keygen (keygen --validator) on their own devices.",
                file=sys.stderr,
            )
            return 2
        print(
            "WARNING: DEMO-ONLY mass-mint: this one process is generating every "
            "validator's private key into one directory. Never use this output "
            "for real consent. Real flow: keygen --validator per device, then "
            "register-validators from .pub files only.",
            file=sys.stderr,
        )
        os.makedirs(out_dir, exist_ok=True)

        validators = {}
        for i in range(n):
            signer = Ed25519Signer.generate()
            key_path = os.path.join(out_dir, f"{i}.key")
            pub_path = os.path.join(out_dir, f"{i}.key.pub")
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            with os.fdopen(os.open(key_path, flags, 0o600), "w", encoding="ascii") as f:
                f.write("ed25519:" + signer.private_bytes().hex() + "\n")
            with open(pub_path, "w", encoding="ascii") as f:
                f.write(signer.public_bytes().hex() + "\n")
            # approvers.json maps operator id -> public key hex
            validators[f"validator:{i}"] = signer.public_bytes().hex()

        approvers_path = os.path.join(out_dir, "approvers.json")
        _write_approvers(
            approvers_path,
            _approvers_config(threshold, n, validators, group=group, demo_only=True),
        )
        print(f"DEMO-ONLY: wrote {n} Ed25519 validator key pairs to {out_dir}/")
        print(f"wrote threshold config (m={threshold}, n={n}) to {approvers_path}")
        print("Distribute each {i}.key to validator {i}; keep approvers.json for the gate.")
        return 0

    # Default: HMAC-SHA256 (v0.1.4)
    if not out:
        print("lokahi: --out is required", file=sys.stderr)
        return 2
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    try:
        fd = os.open(out, flags, 0o600)
    except FileExistsError:
        print(f"lokahi: {out} already exists; use --force to replace it", file=sys.stderr)
        return 2
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(secrets.token_hex(32) + "\n")
    print(f"wrote a new HMAC-SHA256 key to {out}. Keep it private.")
    return 0


def _load_signer(key_file: str) -> Signer:
    """Load a Signer from a key file, auto-detecting HMAC vs Ed25519.

    Ed25519 key files start with the ``ed25519:`` prefix followed by the
    32-byte private key seed as 64 hex chars. HMAC-SHA256 keys are raw hex
    with no prefix. Falls back to HMAC-SHA256 if Ed25519 is unavailable.
    """
    key_bytes = load_key(key_file)
    text = key_bytes.decode("ascii", errors="replace").strip()
    if _ED25519_AVAILABLE and text.startswith("ed25519:"):
        hex_part = text[len("ed25519:"):]
        try:
            seed = bytes.fromhex(hex_part)
            if len(seed) == 32:
                return Ed25519Signer.from_private_bytes(seed)
        except ValueError:
            pass
    return Signer(key_bytes)


def sign_manifest(key_file: str, src: str, out: str) -> int:
    try:
        with open(src, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("manifest must be a JSON object")
        data.pop("signature", None)
        manifest = Manifest.from_dict(data)
        if manifest.tools is not None:
            validate_tool_policy(manifest.tools)
        signer = _load_signer(key_file)
        manifest.sign(signer)
    except (OSError, ValueError) as exc:
        print(f"lokahi: cannot sign {src}: {exc}", file=sys.stderr)
        return 2
    signed = manifest.to_dict()
    signed["signature"] = manifest.signature
    # Record the key type used for transparency.
    if _ED25519_AVAILABLE and isinstance(signer, Ed25519Signer):
        signed["signature_algorithm"] = "ed25519"
    else:
        signed["signature_algorithm"] = "hmac-sha256"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(signed, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"signed manifest for {manifest.node} written to {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Create Lokahi keys and sign manifests")
    sub = p.add_subparsers(dest="command", required=True)

    k = sub.add_parser("keygen", help="Write a new key file")
    k.add_argument("--out", default=None, help="Where to write the key (required for single-key mode)")
    k.add_argument("--force", action="store_true", help="Replace an existing key file")
    k.add_argument(
        "--ed25519",
        action="store_true",
        help="Generate an Ed25519 key instead of HMAC-SHA256",
    )
    k.add_argument(
        "--threshold",
        type=int,
        default=None,
        help="Threshold m for m-of-n validator key generation",
    )
    k.add_argument(
        "--n",
        type=int,
        default=None,
        help="Total number n of validators for threshold key generation",
    )
    k.add_argument(
        "--out-dir",
        default=None,
        help="Output directory for DEMO-ONLY threshold mass-mint (requires --demo-only)",
    )
    k.add_argument(
        "--group",
        default=None,
        help="Optional named consent group to record in approvers.json",
    )
    k.add_argument(
        "--validator",
        action="store_true",
        help="Generate ONE validator's own Ed25519 key locally (per-validator self-keygen); "
        "writes --out (private, 0600) and --out.pub (shareable public key)",
    )
    k.add_argument(
        "--operator",
        default=None,
        help="Operator id for --validator, as it will appear in approvers.json (e.g. validator:0)",
    )
    k.add_argument(
        "--demo-only",
        action="store_true",
        help="Allow the old one-process mass-mint (keygen --threshold) for local demo/test only; "
        "refused in production contexts (LOKAHI_ENV=production / LOKAHI_PRODUCTION)",
    )

    r = sub.add_parser(
        "register-validators",
        help="Assemble approvers.json from validators' public keys only (no private keys)",
    )
    r.add_argument("--threshold", type=int, required=True, help="Threshold m")
    r.add_argument("--n", type=int, required=True, help="Total number n of validators")
    r.add_argument("--out", required=True, help="approvers.json path to write")
    r.add_argument("--group", default=None, help="Optional named consent group to record")
    r.add_argument(
        "--pubkey",
        action="append",
        required=True,
        metavar="OPERATOR=PATH",
        help="One validator's public key: operator id and its .pub file (repeat n times)",
    )

    m = sub.add_parser("manifest", help="Validate and sign a manifest JSON file")
    m.add_argument("--key-file", required=True, help="The manifest signing key")
    m.add_argument("--in", dest="src", required=True, help="Unsigned manifest JSON")
    m.add_argument("--out", required=True, help="Where to write the signed manifest")

    a = p.parse_args(argv)
    if a.command == "keygen":
        return keygen(
            a.out,
            a.force,
            ed25519=a.ed25519,
            threshold=a.threshold,
            n=a.n,
            out_dir=a.out_dir,
            group=a.group,
            validator=a.validator,
            operator=a.operator,
            demo_only=a.demo_only,
        )
    if a.command == "register-validators":
        pubkeys = {}
        for spec in a.pubkey:
            operator, sep, value = spec.partition("=")
            if not sep or not operator:
                print(f"lokahi: --pubkey must be OPERATOR=PATH, got {spec!r}", file=sys.stderr)
                return 2
            if operator in pubkeys:
                print(f"lokahi: duplicate --pubkey for {operator}", file=sys.stderr)
                return 2
            if os.path.exists(value):
                try:
                    with open(value, encoding="ascii") as f:
                        pubkeys[operator] = f.read().strip()
                except OSError as exc:
                    print(f"lokahi: cannot read public key file {value}: {exc}", file=sys.stderr)
                    return 2
            else:
                # Accept an inline 64-hex public key as a value, never a file path that is missing.
                try:
                    raw = bytes.fromhex(value.strip())
                except ValueError:
                    print(f"lokahi: public key file not found: {value}", file=sys.stderr)
                    return 2
                if len(raw) != 32:
                    print(f"lokahi: public key file not found: {value}", file=sys.stderr)
                    return 2
                pubkeys[operator] = value.strip()
        return register_validators(pubkeys, m=a.threshold, n=a.n, out_path=a.out, group=a.group)
    return sign_manifest(a.key_file, a.src, a.out)


if __name__ == "__main__":
    sys.exit(main())
