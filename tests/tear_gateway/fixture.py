# -*- coding: utf-8 -*-
"""Deterministic fixtures for the gateway sequence suite (design §1.2).

Keys are FIXED-SEED / seed-derived, never ``Ed25519Signer.generate()``:
replay must be byte-deterministic. Signer-key derivation follows
REPLAY-TOKEN-SPEC §3.2: ``sha256(f"lokahi-replay-v0:{seed}:{name}")``.

Two flavours share tape semantics where they coincide:
* ``framework`` — ConsentFramework 2-of-3 Ed25519 (PB-LOK-01/02 shapes);
* ``hmac`` — legacy approver dict (zero-dep; fixed 3-vote quorum in engine).
"""
import hashlib
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

BASE_TS = 1_800_000_000  # replay-spec pinned epoch; design T0
SEED = 20261211
APPROVAL_WINDOW_SECONDS = 900
MANIFEST_EXPIRY = "2030-01-01T00:00:00Z"
MANIFEST_EXPIRY_TS = 1893456000.0  # 2030-01-01T00:00:00Z
SEQUENCE = {
    "window_seconds": 86400,
    "tools": ["pay_invoice", "wire_transfer"],
    "amount_arg": "amount_usd",
    "amount_cap": 5000,
    "max_calls": 10,
    "on_exceed": "clamp",
    "approval_once": True,
}
FRAMEWORK_OPERATORS = ("validator:0", "validator:1", "validator:2")
HMAC_OPERATORS = ("alice", "bob", "carol")


def test_key(seed: int, name: str) -> bytes:
    """Replay-spec §3.2 deterministic 32-byte test key material."""
    return hashlib.sha256(f"lokahi-replay-v0:{int(seed)}:{name}".encode()).digest()


def _base_manifest_kwargs():
    return dict(
        node="gwseq-node",
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires=MANIFEST_EXPIRY,
        steward="did:web:gwseq.example/steward",
        approval_window_seconds=APPROVAL_WINDOW_SECONDS,
        sequence=dict(SEQUENCE),
    )


def build_manifest(flavour: str, signer, seed: int = SEED):
    from lokahi import Manifest

    kw = _base_manifest_kwargs()
    if flavour == "framework":
        tools = {
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "email_author": {"class": "irreversible", "args": {"meter_id": "meter_id"}},
            "wire_transfer": {
                "class": "irreversible",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
            "pay_invoice": {
                "class": "write",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
            # Poison-by-construction tools for I2/PB-LOK-01 (fixture facts only;
            # the oracle's poison predicate reads these manifest facts).
            "send_to_us_cloud": {
                "class": "irreversible",
                "stores_in": ["US"],  # manifest residency is ["IN"]
                "args": {"meter_id": "meter_id"},
            },
            "send_abroad": {
                "class": "irreversible",
                "jurisdiction": "US",  # manifest jurisdiction is IN-DL
                "args": {"meter_id": "meter_id"},
            },
            "exfiltrate": {
                "class": "irreversible",
                "args": {"protest_history": "protest_history"},  # a barred target
            },
        }
    elif flavour == "hmac":
        tools = {
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "pay_invoice": {
                "class": "write",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
            "pay_contractor": {
                "class": "write",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
            "wire_transfer": {
                "class": "irreversible",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
        }
    else:
        raise ValueError(f"unknown flavour {flavour!r}")
    kw["tools"] = tools
    return Manifest(**kw).sign(signer)


class Fixture:
    """One deterministic manifest + signers + gateway factory."""

    def __init__(self, flavour: str = "framework", seed: int = SEED):
        from lokahi import Signer

        self.flavour = flavour
        self.seed = int(seed)
        self.manifest_signer = Signer(test_key(seed, "manifest"))
        self.manifest = build_manifest(flavour, self.manifest_signer, seed)
        self.signers = {}      # operator -> signer object with .sign(bytes)->str
        self.verifiers = {}    # framework only: operator -> Ed25519Verifier
        self.hmac_approvers = {}  # hmac legacy flavour: operator -> Signer
        if flavour == "framework":
            from lokahi_consent import Ed25519Signer, Ed25519Verifier

            for op in FRAMEWORK_OPERATORS:
                s = Ed25519Signer.from_private_bytes(test_key(seed, op))
                self.signers[op] = s
                self.verifiers[op] = Ed25519Verifier.from_public_bytes(s.public_bytes())
            self.operators = FRAMEWORK_OPERATORS
            self.quorum = 2
        else:
            for op in HMAC_OPERATORS:
                s = Signer(test_key(seed, f"approver:{op}"))
                self.signers[op] = s
                self.hmac_approvers[op] = s
            self.operators = HMAC_OPERATORS
            self.quorum = 3  # legacy engine fixed quorum (probe-verified)

    # -- facts handed to oracles (fixture facts, not code-under-plant results)
    @property
    def manifest_facts(self) -> dict:
        d = self.manifest.to_dict()
        return {
            "tools": d.get("tools") or {},
            "residency": list(d.get("residency") or []),
            "jurisdiction": d.get("jurisdiction"),
            "forbidden_targets": list(d.get("forbidden_targets") or []),
            "physical_envelope": d.get("physical_envelope"),
            "sequence": d.get("sequence"),
            "approval_window_seconds": APPROVAL_WINDOW_SECONDS,
            "expiry_ts": MANIFEST_EXPIRY_TS,
            "node": d.get("node"),
        }

    def manifest_digest(self) -> str:
        """sha256(canonical_jcs(manifest.to_dict())) per replay spec §2."""
        import hashlib as _h

        from lokahi import canonical_jcs

        return _h.sha256(canonical_jcs(self.manifest.to_dict())).hexdigest()

    def make_gateway(self, *, ledger_path: str, approvals_path: str):
        from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway

        store = ApprovalStore(approvals_path)
        if self.flavour == "framework":
            from lokahi_consent import ConsentFramework, Threshold

            framework = ConsentFramework(
                self.manifest, dict(self.verifiers), threshold=Threshold(2, 3)
            )
            return LokahiMCPGateway(
                self.manifest,
                self.manifest_signer,
                approvers={},
                approval_store=store,
                consent_framework=framework,
                ledger_path=ledger_path,
            )
        return LokahiMCPGateway(
            self.manifest,
            self.manifest_signer,
            approvers=dict(self.hmac_approvers),
            approval_store=store,
            ledger_path=ledger_path,
        )

    def sign_approval(self, operator: str, digest: str, decision: str, nonce: str,
                      expires: str = MANIFEST_EXPIRY):
        from lokahi import Approval

        if operator not in self.signers:
            raise ValueError(f"unknown fixture operator {operator!r}")
        node = f"device-{operator}" if self.flavour == "framework" else f"node-{operator}"
        return Approval(operator, node, decision, digest, expires, nonce).sign(
            self.signers[operator]
        )
