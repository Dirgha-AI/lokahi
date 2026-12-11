# -*- coding: utf-8 -*-
"""Replay tokens for gateway tapes, reconciled with REPLAY-TOKEN-SPEC v0.

Adopted from the spec where compatible (deviations listed in README.md):
* Token grammar ``lokahi1_<base32-nopad(payload || sha256(payload)[:4])>``
  with payload fields schema=1, seed, tape_sha256, commit_sha, tree_dirty,
  manifest_sha256, outcome_sha256, canon=2 (RFC 8785), base_ts=1800000000.
* Spec tape steps (JSONL, canonical): seq/kind/tool/args_digest/actor/
  ts_offset, kind in {call, approve}; approve adds decision, action_digest,
  nonce, nonce_digest, expires_offset. args_digest =
  sha256(canonical_jcs({"args":..,"tool":..})).
* Outcome vector per spec §5: per call {seq, tool, verdict, reasons,
  quorum_met, quorum_required, outcome}; outcome_sha256 is failure identity.
* Seed-derived nonces sha256(f"lokahi1:{seed}:{seq}:{actor}")[:24] (§3.2)
  are used by ``build_simple_spec_tape`` below.

Deviations (Phase 0, gateway host only — spec v0 driver is evaluate()):
* Internal driver tapes (tapes.py) are synthetic-vault tapes with raw args
  plus a ``restart`` op the spec tape cannot express; this module projects a
  recorded run to a spec tape (call/approve subsequence). Restart steps are
  harness steps recorded in hosts.executed_steps, NOT in the spec tape hash.
  Restart tapes therefore do not claim spec-token replayability in Phase 0.
* Internal sign steps may use explicit nonce_tag nonces; spec-projection
  records the actual executed nonce (digest-verified). The dedicated
  round-trip test uses §3.2 seed-derived nonces (nonce_for) explicitly.
"""
import base64
import binascii
import hashlib
import json
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
TOOLS = os.path.join(ROOT, "tools")
for _p in (TOOLS, os.path.dirname(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from lokahi import canonical_jcs  # noqa: E402

BASE_TS = 1_800_000_000
SCHEMA_VERSION = 1
CANON_VERSION = 2
TOKEN_PREFIX = "lokahi1_"
_CHECKSUM_BYTES = 4
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX_COMMIT = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
APPROVAL_TTL_SECONDS = 86_400


class ReplayError(ValueError):
    pass


class DivergenceError(ReplayError):
    pass


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_obj(obj) -> str:
    return sha256_hex(canonical_jcs(obj))


def args_digest(tool: str, args) -> str:
    return digest_obj({"args": args, "tool": tool})


def nonce_for(seed: int, seq: int, actor: str) -> str:
    return sha256_hex(f"lokahi1:{int(seed)}:{int(seq)}:{actor}".encode())[:24]


def expires_iso(expires_offset: int) -> str:
    import datetime as dt

    when = dt.datetime.fromtimestamp(BASE_TS + int(expires_offset), tz=dt.timezone.utc)
    return when.isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Spec tape steps
# ---------------------------------------------------------------------------

def validate_step(step):
    if not isinstance(step, dict):
        raise ReplayError("tape step is not an object")
    for field in ("seq", "kind", "tool", "args_digest", "actor", "ts_offset"):
        if field not in step:
            raise ReplayError(f"tape step missing {field!r}: {step!r}")
    if step["kind"] not in ("call", "approve"):
        raise ReplayError(f"kind must be call|approve, got {step['kind']!r}")
    if not _HEX64.match(str(step["args_digest"])):
        raise ReplayError("args_digest is not hex64")
    if not isinstance(step["ts_offset"], int) or isinstance(step["ts_offset"], bool):
        raise ReplayError("ts_offset must be int seconds")
    if step["kind"] == "approve":
        for field in ("decision", "action_digest", "nonce", "nonce_digest", "expires_offset"):
            if field not in step:
                raise ReplayError(f"approve step missing {field!r}")
        if not _HEX64.match(str(step["action_digest"])):
            raise ReplayError("action_digest is not hex64")
        if sha256_hex(str(step["nonce"]).encode()) != step["nonce_digest"]:
            raise ReplayError("nonce_digest does not match nonce")
    return step


def tape_to_jsonl(steps) -> str:
    return "".join(canonical_jcs(s).decode("utf-8") + "\n" for s in steps)


def tape_from_jsonl(text: str):
    steps = []
    for line in text.splitlines():
        if not line.strip():
            continue
        step = json.loads(line)
        validate_step(step)
        steps.append(step)
    return steps


def tape_hash(steps) -> str:
    return sha256_hex(tape_to_jsonl(steps).encode("utf-8"))


def outcome_entry(outcome: dict, seq: int, tool: str) -> dict:
    return {
        "seq": int(seq),
        "tool": tool,
        "verdict": outcome["verdict"],
        "reasons": list(outcome["reasons"]),
        "quorum_met": int(outcome.get("quorum_met", 0)),
        "quorum_required": int(outcome.get("quorum_required", 0)),
        "outcome": outcome.get("outcome", ""),
    }


def outcome_vector_hash(vector) -> str:
    return digest_obj({"vector": vector})


# ---------------------------------------------------------------------------
# Token codec (spec §1-2)
# ---------------------------------------------------------------------------

def encode_token(payload: dict) -> str:
    body = canonical_jcs(payload)
    blob = body + hashlib.sha256(body).digest()[:_CHECKSUM_BYTES]
    return TOKEN_PREFIX + base64.b32encode(blob).decode("ascii").rstrip("=").lower()


def validate_payload(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ReplayError("token payload is not an object")
    for field in ("schema", "seed", "tape_sha256", "commit_sha", "tree_dirty",
                  "manifest_sha256", "outcome_sha256", "canon", "base_ts"):
        if field not in payload:
            raise ReplayError(f"token payload missing {field!r}")
    if payload["schema"] != SCHEMA_VERSION:
        raise ReplayError(f"unsupported schema {payload['schema']!r}")
    if payload["canon"] != CANON_VERSION:
        raise ReplayError("canon must be 2 (RFC 8785)")
    if not isinstance(payload["seed"], int) or isinstance(payload["seed"], bool) or payload["seed"] < 0:
        raise ReplayError("seed must be a non-negative int")
    for field in ("tape_sha256", "manifest_sha256", "outcome_sha256"):
        if not _HEX64.match(str(payload[field])):
            raise ReplayError(f"{field} is not hex64")
    if payload["commit_sha"] is not None and not _HEX_COMMIT.match(str(payload["commit_sha"])):
        raise ReplayError("commit_sha must be hex40/64 or null")
    if payload["base_ts"] != BASE_TS:
        raise ReplayError("base_ts != 1800000000")
    return payload


def decode_token(token: str) -> dict:
    if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX):
        raise ReplayError(f"token must start with {TOKEN_PREFIX!r}")
    body = token[len(TOKEN_PREFIX):]
    if not re.fullmatch(r"[a-z2-7]+", body or ""):
        raise ReplayError("token body is not lowercase base32 (no padding)")
    padded = body.upper()
    padded += "=" * (-len(padded) % 8)
    try:
        blob = base64.b32decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise ReplayError(f"token body does not decode: {exc}") from exc
    if len(blob) <= _CHECKSUM_BYTES:
        raise ReplayError("token too short")
    payload_bytes, checksum = blob[:-_CHECKSUM_BYTES], blob[-_CHECKSUM_BYTES:]
    if hashlib.sha256(payload_bytes).digest()[:_CHECKSUM_BYTES] != checksum:
        raise ReplayError("token checksum mismatch")
    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ReplayError(f"token payload is not JSON: {exc}") from exc
    validate_payload(payload)
    if encode_token(payload) != token:
        raise ReplayError("token is not in canonical encoding")
    return payload


def make_payload(*, seed, steps, commit_sha, tree_dirty, manifest_sha256, vector) -> dict:
    return {
        "schema": SCHEMA_VERSION,
        "seed": int(seed),
        "tape_sha256": tape_hash(steps),
        "commit_sha": commit_sha,
        "tree_dirty": bool(tree_dirty),
        "manifest_sha256": manifest_sha256,
        "outcome_sha256": outcome_vector_hash(vector),
        "canon": CANON_VERSION,
        "base_ts": BASE_TS,
    }


def mint_token(*, seed, steps, vector, manifest_sha256, commit_sha, tree_dirty) -> str:
    return encode_token(make_payload(
        seed=seed, steps=steps, commit_sha=commit_sha, tree_dirty=tree_dirty,
        manifest_sha256=manifest_sha256, vector=vector))


# ---------------------------------------------------------------------------
# Projection of a recorded in-process run to a spec tape (synthetic vault)
# ---------------------------------------------------------------------------

def spec_tape_from_executed(executed_steps, *, actor: str = "agent:allocator-2"):
    """Project hosts.executed_steps to (spec_steps, vault, vector).

    Restart records are skipped (documented deviation): the spec tape hash
    therefore binds only the call/approve subsequence.
    """
    steps, vault, vector = [], {}, []
    for rec in executed_steps:
        if rec.get("op") == "restart":
            continue
        seq = len(steps)
        if rec["op"] == "call":
            ad = args_digest(rec["tool"], rec["args"])
            vault[ad] = rec["args"]
            step = {"seq": seq, "kind": "call", "tool": rec["tool"], "args_digest": ad,
                    "actor": actor, "ts_offset": int(rec["t"])}
            validate_step(step)
            steps.append(step)
            vector.append(outcome_entry(rec["outcome"], seq, rec["tool"]))
        elif rec["op"] == "sign":
            approval = rec["approval"]
            body = {k: approval[k] for k in
                    ("operator", "node", "decision", "action_digest", "expires", "nonce")}
            # expires_offset is derived arithmetically from the recorded ISO
            # expiry (fixture default 2030-01-01); replay re-derives the same
            # ISO string via expires_iso(), so the round-trip is exact.
            import datetime as dt
            exp = dt.datetime.fromisoformat(approval["expires"].replace("Z", "+00:00"))
            expires_offset = int(exp.timestamp()) - BASE_TS
            step = {"seq": seq, "kind": "approve", "tool": rec.get("tool", ""),
                    "args_digest": digest_obj(body), "actor": rec["operator"],
                    "ts_offset": int(rec.get("t", 0)), "decision": rec["decision"],
                    "action_digest": rec["digest"], "nonce": rec["nonce"],
                    "nonce_digest": sha256_hex(rec["nonce"].encode()),
                    "expires_offset": expires_offset}
            # tool for approve steps: spec requires tool on every step; the
            # reference recorder uses the bound call's tool. Recover it from
            # the most recent call step in the projection if not recorded.
            if not step["tool"]:
                for prev in reversed(steps):
                    if prev["kind"] == "call":
                        step["tool"] = prev["tool"]
                        break
            validate_step(step)
            steps.append(step)
    return steps, vault, vector


# ---------------------------------------------------------------------------
# Replay a spec tape over a fresh InProcessHost (synthetic vault)
# ---------------------------------------------------------------------------

def replay_spec_tape(token: str, steps, vault: dict, *, fixture, workdir: str,
                     expected_commit=None, expected_tree_dirty=None):
    """Replay call/approve spec steps; fail closed on any drift (spec §6).

    Returns the replayed outcome vector. Raises DivergenceError when the
    tape/manifest/commit/outcome hashes diverge, ReplayError when the run
    cannot be performed (missing vault, dirty-token with expected commit).
    """
    from tear_gateway.hosts import InProcessHost

    payload = decode_token(token)
    if tape_hash(steps) != payload["tape_sha256"]:
        raise DivergenceError("tape hash mismatch vs token")
    if expected_commit is not None and payload["commit_sha"] != expected_commit:
        raise DivergenceError("commit drift vs token")
    if payload["tree_dirty"] and expected_commit is not None:
        raise ReplayError("token recorded on dirty tracked tree; commit does not reproduce it")
    if expected_tree_dirty is not None and bool(expected_tree_dirty) != bool(payload["tree_dirty"]):
        raise DivergenceError("tree-dirtiness drift vs token")
    if fixture.manifest_digest() != payload["manifest_sha256"]:
        raise DivergenceError("manifest drift vs token")
    host = InProcessHost(workdir, fixture)
    vector = []
    for step in steps:
        validate_step(step)
        if step["kind"] == "call":
            if step["args_digest"] not in vault:
                raise ReplayError(f"seq {step['seq']}: missing synthetic vault args")
            args = vault[step["args_digest"]]
            if args_digest(step["tool"], args) != step["args_digest"]:
                raise ReplayError(f"seq {step['seq']}: vault args do not hash to args_digest")
            outcome = host.call(step["tool"], args, step["ts_offset"])
            vector.append(outcome_entry(outcome, step["seq"], step["tool"]))
        else:
            host.sign(
                digest=step["action_digest"], operator=step["actor"],
                decision=step["decision"], nonce=step["nonce"],
                expires=expires_iso(step["expires_offset"]),
            )
    if outcome_vector_hash(vector) != payload["outcome_sha256"]:
        raise DivergenceError(
            f"outcome divergence: token pins {payload['outcome_sha256']}, "
            f"replay produced {outcome_vector_hash(vector)}")
    return vector
