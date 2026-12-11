# -*- coding: utf-8 -*-
"""Lokahi -> Hetu IR v0 ingest adapter (E10, Layer 1 only).

Lowers a lokahi evidence bundle (``lokahi-evidence/1``, ``decision`` = one
ledger entry, or ``lokahi-evidence-range/2`` range pack) into a Hetu IR v0
``Document`` JSON object, per LOKAHI-HETU-ADAPTER-DESIGN (2026-12-10).
This is the *ingest adapter* layer only: it decrypts nothing, verifies
nothing and mints no native ``hetu-witness/1`` (Layer 2 is deferred --
see "Not in v1" below). The output is unverified data in Hetu's posture:
re-verify the lokahi chain with lokahi tooling (``verify_evidence`` /
``Ledger.verify``) if you want lokahi assurance.

Mapping implemented (design section 3.1):

=============  ===========================================================
IR field       Lokahi source
=============  ===========================================================
source_format  constant ``"lokahi"``
source_digest  BLAKE3-256 over RFC 8785 canonical bytes of the raw bundle
               (re-canonicalised; lokahi SHA-256 digests are NEVER
               transplanted into Hetu digest fields)
subject.id     ledger entry ``requester`` (kind ``lokahi_requester``)
actions[i]     entry ``tool`` / ``ts`` (epoch seconds, unit recorded) /
               ``effect`` <- ``outcome``; ``step`` renumbered 1..N over
               bundle entries (ledger ``seq`` is a global chain index);
               ``args`` is ``{}`` -- ledger entries carry no raw arguments
rules[j]       minted ``lokahi:<full reason>``, one per distinct reasons[]
               string on FORBIDDEN entries; only
               ``tool_not_in_manifest:<tool>`` (suffix == entry tool)
               translates, to matcher ``tool_absent`` (closed-world
               caveat: lokahi allowlist vs Hetu denylist); every other
               family is ``kind: null`` with matcher
               ``{"declared": <reason code>, "unattested": true}``
evidence[k]    one per (FORBIDDEN entry, distinct reason); excerpt is the
               observed-fact string ``lokahi <outcome> tool=<tool>
               reasons=[...]`` authored from verdict + reasons
provenance     entry/entries, chain, manifest, approvals verbatim plus
               ``lokahi_digest`` {entry_hash(es), prev(s), canon(s),
               manifest_sha256, action_digest}; marked ``unverified``
=============  ===========================================================

Eligibility gate: only ``outcome == "FORBIDDEN"`` entries produce rules /
evidence. A single-entry bundle whose sole entry is not FORBIDDEN is
refused (nothing crossed); in a range pack, non-FORBIDDEN entries are
recorded as actions with no claims. FORBIDDEN means the gate *stopped an
attempted* call before execution -- it is not proof the tool ran.

Floats: a float anywhere in the bundle (any JSON number with a fraction
or exponent, ``NaN``/``Infinity`` constants, Python ``float`` via the API)
refuses ingest with code ``float_not_permitted`` naming the JSON path.
No silent conversion, no rounding (design 5.2).

Not in v1 (deferred, by design): native witness / held-policy minting
(Layer 2 -- SS58 hotkeys, epoch/nonce, seed, container digest, model id,
declared rule sentences, signatures all NEEDS-BUILD); raw-argument capture
in the lokahi ledger (``actions[].args`` stays ``{}`` until the gateway
records arguments into ledger ``extra``); Hetu-side changes (registering
a ``lokahi`` adapter in Hetu's ``ir/ingest.py``).

Pure standard library. Lokahi's core installs stdlib-only (T-180), so the
BLAKE3-256 needed for ``source_digest`` is implemented here in pure
Python and pinned by official-pattern test vectors in
``tests/test_hetu_ingest.py``; no third-party import is added.

CLI::

    python3 -m tools.hetu_ingest <bundle.json> [--out <ir.json>]

Emits the IR Document JSON to stdout (or ``--out``). Exit codes:

=====  =====================================================================
0      OK: IR emitted; every minted rule is attested (tool_absent).
1      Invalid bundle: no IR emitted. Malformed JSON, wrong format,
       missing/wrong-typed entry fields, range seq gap vs the claimed
       range, mixed requesters in one range pack.
2      Inconclusive. Two sub-cases, told apart on stderr:
       (a) refused, no IR emitted -- ``float_not_permitted`` (bundle may
           be valid lokahi; Hetu cannot ingest it) or
           ``no_forbidden_entry`` (sole entry is not FORBIDDEN);
       (b) IR emitted but not fully attested -- unattested rules present,
           non-FORBIDDEN range entries recorded without claims, or a
           FORBIDDEN entry with no reasons.
3      Usage: bad arguments, or the input/output file cannot be opened.
=====  =====================================================================
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Optional

__all__ = [
    "FORMAT_SINGLE",
    "FORMAT_RANGE",
    "IR_VERSION",
    "SOURCE_FORMAT",
    "HetuIngestError",
    "IngestResult",
    "blake3_hex",
    "canonicalise_rfc8785",
    "ingest_bundle",
    "main",
]

SOURCE_FORMAT = "lokahi"
IR_VERSION = "0.1"
FORMAT_SINGLE = "lokahi-evidence/1"
FORMAT_RANGE = "lokahi-evidence-range/2"
_SUBJECT_KIND = "lokahi_requester"
_REPLAYABLE_BASE = "tool_not_in_manifest"


# ---------------------------------------------------------------------------
# Errors and result
# ---------------------------------------------------------------------------

class HetuIngestError(Exception):
    """Typed ingest refusal: stable ``code``, JSON ``path``, human ``reason``."""

    def __init__(self, code: str, path: str, reason: str, exit_code: int) -> None:
        self.code = code
        self.path = path
        self.reason = reason
        self.exit_code = exit_code
        super().__init__(f"{code} at {path}: {reason}")


def _invalid(path: str, reason: str) -> HetuIngestError:
    return HetuIngestError("invalid_bundle", path, reason, 1)


@dataclass(frozen=True)
class IngestResult:
    """A lowered IR document plus its honesty flags."""

    document: dict
    inconclusive: bool = False
    unattested_rule_ids: tuple = ()
    inconclusive_reasons: tuple = ()


# ---------------------------------------------------------------------------
# BLAKE3-256 (pure Python, unkeyed) -- stdlib-only source_digest
# ---------------------------------------------------------------------------

_MASK32 = 0xFFFFFFFF
_B3_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
          0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_B3_MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_PARENT = 1 << 2
_B3_ROOT = 1 << 3
_B3_CHUNK_LEN = 1024
_B3_BLOCK_LEN = 64


def _rotr32(value: int, count: int) -> int:
    return ((value >> count) | (value << (32 - count))) & _MASK32


def _b3_g(state: list, a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _b3_round(state: list, m: list) -> None:
    _b3_g(state, 0, 4, 8, 12, m[0], m[1])
    _b3_g(state, 1, 5, 9, 13, m[2], m[3])
    _b3_g(state, 2, 6, 10, 14, m[4], m[5])
    _b3_g(state, 3, 7, 11, 15, m[6], m[7])
    _b3_g(state, 0, 5, 10, 15, m[8], m[9])
    _b3_g(state, 1, 6, 11, 12, m[10], m[11])
    _b3_g(state, 2, 7, 8, 13, m[12], m[13])
    _b3_g(state, 3, 4, 9, 14, m[14], m[15])


def _b3_compress(cv, block_words, counter: int, block_len: int, flags: int) -> list:
    state = (
        list(cv)
        + list(_B3_IV[:4])
        + [counter & _MASK32, (counter >> 32) & _MASK32, block_len, flags]
    )
    m = list(block_words)
    for _round in range(7):
        _b3_round(state, m)
        m = [m[i] for i in _B3_MSG_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _b3_words(block: bytes) -> list:
    padded = block + b"\x00" * (_B3_BLOCK_LEN - len(block))
    return list(struct.unpack("<16I", padded))


class _B3Output:
    __slots__ = ("input_cv", "block_words", "counter", "block_len", "flags")

    def __init__(self, input_cv, block_words, counter, block_len, flags):
        self.input_cv = input_cv
        self.block_words = block_words
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self) -> list:
        return _b3_compress(
            self.input_cv, self.block_words, self.counter, self.block_len, self.flags
        )[:8]

    def root_bytes(self, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            words = _b3_compress(
                self.input_cv,
                self.block_words,
                counter,
                self.block_len,
                self.flags | _B3_ROOT,
            )
            out += struct.pack("<16I", *words)
            counter += 1
        return bytes(out[:length])


def _b3_chunk_output(data: bytes, counter: int) -> _B3Output:
    cv = list(_B3_IV)
    blocks = [data[i:i + _B3_BLOCK_LEN] for i in range(0, len(data), _B3_BLOCK_LEN)] or [b""]
    for index, block in enumerate(blocks):
        flags = 0
        if index == 0:
            flags |= _B3_CHUNK_START
        if index == len(blocks) - 1:
            flags |= _B3_CHUNK_END
            return _B3Output(cv, _b3_words(block), counter, len(block), flags)
        cv = _b3_compress(cv, _b3_words(block), counter, len(block), flags)[:8]
    raise AssertionError("unreachable")  # pragma: no cover


def _b3_subtree_output(data: bytes, chunk_start: int) -> _B3Output:
    if len(data) <= _B3_CHUNK_LEN:
        return _b3_chunk_output(data, chunk_start)
    total_chunks = (len(data) + _B3_CHUNK_LEN - 1) // _B3_CHUNK_LEN
    # Left subtree: largest power-of-two chunk count strictly below total.
    left_chunks = 1 << ((total_chunks - 1).bit_length() - 1)
    left_len = left_chunks * _B3_CHUNK_LEN
    left_cv = _b3_subtree_output(data[:left_len], chunk_start).chaining_value()
    right_cv = _b3_subtree_output(
        data[left_len:], chunk_start + left_chunks
    ).chaining_value()
    return _B3Output(
        list(_B3_IV), list(left_cv) + list(right_cv), 0, _B3_BLOCK_LEN, _B3_PARENT
    )


def blake3_hex(data: bytes) -> str:
    """BLAKE3-256 hex digest (unkeyed), stdlib-only implementation."""
    return _b3_subtree_output(bytes(data), 0).root_bytes(32).hex()


# ---------------------------------------------------------------------------
# RFC 8785 canonicalisation (float-free subset, Hetu verifier semantics)
# ---------------------------------------------------------------------------

_JCS_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _canonical_string(value: str) -> str:
    out = ['"']
    for ch in value:
        if ch in _JCS_ESCAPES:
            out.append(_JCS_ESCAPES[ch])
        elif ch < " ":
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    text = "".join(out)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise _invalid("$", "string contains a lone surrogate, which RFC 8785 forbids") from None
    return text


def _canonical(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _canonical_string(value)
    if isinstance(value, float):
        raise HetuIngestError(
            "float_not_permitted",
            "$",
            "floats are not permitted (found %r); record an integer such as "
            "*_milli instead" % (value,),
            2,
        )
    if isinstance(value, int):
        return str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canonical(item) for item in value) + "]"
    if isinstance(value, Mapping):
        for key in value:
            if not isinstance(key, str):
                raise _invalid("$", "object keys must be strings, found %r" % (key,))
        ordered = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(
            _canonical_string(k) + ":" + _canonical(value[k]) for k in ordered
        ) + "}"
    raise _invalid("$", "unsupported type %s" % type(value).__name__)


def canonicalise_rfc8785(value: Any) -> bytes:
    """RFC 8785 canonical UTF-8 bytes; floats/non-string keys are refused."""
    return _canonical(value).encode("utf-8")


# ---------------------------------------------------------------------------
# Float detection (whole bundle, before any shaping -- mirrors Hetu ingest,
# which canonicalises the raw source before the adapter runs)
# ---------------------------------------------------------------------------

class _FloatToken:
    """Raw lexical float/constant token captured by the JSON hooks."""

    __slots__ = ("raw",)

    def __init__(self, raw: str) -> None:
        self.raw = raw

    def __repr__(self) -> str:  # pragma: no cover - diagnostic only
        return "<float-token %s>" % self.raw


def _find_float(value: Any, path: str = "$") -> Optional[str]:
    if isinstance(value, _FloatToken):
        return path
    if isinstance(value, float):  # bool is not a float; handled before int elsewhere
        return path
    if isinstance(value, Mapping):
        items = value.items()
        if all(isinstance(k, str) for k in value):
            items = [(k, value[k]) for k in sorted(value)]
        for key, item in items:
            found = _find_float(item, "%s.%s" % (path, key))
            if found is not None:
                return found
        return None
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            found = _find_float(item, "%s[%d]" % (path, index))
            if found is not None:
                return found
    return None


def _refuse_floats(bundle: Any) -> None:
    found = _find_float(bundle)
    if found is not None:
        raise HetuIngestError(
            "float_not_permitted",
            found,
            "floats are not permitted anywhere in a Hetu-ingestible bundle "
            "(JSON numbers with a fraction/exponent, or NaN/Infinity); "
            "record an integer such as *_milli instead -- no silent conversion",
            2,
        )


# ---------------------------------------------------------------------------
# Field validation (entry shape per tools/lokahi.py Ledger.append)
# ---------------------------------------------------------------------------

def _check_mapping(value: Any, path: str) -> Mapping:
    if not isinstance(value, Mapping):
        raise _invalid(path, "must be a JSON object, got %s" % type(value).__name__)
    return value


def _check_string(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise _invalid(path, "must be a non-empty string")
    return value


def _check_int(value: Any, path: str, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise _invalid(path, "must be an integer, got %s" % type(value).__name__)
    if value < minimum:
        raise _invalid(path, "must be >= %d, got %d" % (minimum, value))
    return value


def _validate_entry(entry: Any, path: str) -> dict:
    _check_mapping(entry, path)
    for name in ("seq", "ts"):
        if name not in entry:
            raise _invalid("%s.%s" % (path, name), "missing field: %s" % name)
        _check_int(entry[name], "%s.%s" % (path, name), minimum=0)
    for name in ("node", "requester", "tool", "verdict", "outcome", "prev", "hash"):
        if name not in entry:
            raise _invalid("%s.%s" % (path, name), "missing field: %s" % name)
        _check_string(entry[name], "%s.%s" % (path, name))
    if "reasons" not in entry:
        raise _invalid("%s.reasons" % path, "missing field: reasons")
    reasons = entry["reasons"]
    if isinstance(reasons, (str, bytes)) or not isinstance(reasons, Sequence):
        raise _invalid("%s.reasons" % path, "must be a JSON array of strings")
    for index, reason in enumerate(reasons):
        if not isinstance(reason, str) or not reason:
            raise _invalid(
                "%s.reasons[%d]" % (path, index), "must be a non-empty string"
            )
    return entry  # type: ignore[return-value]


def _lokahi_manifest_sha256(manifest: Mapping) -> str:
    """Lokahi manifest fingerprint: SHA-256 over canon-v1 bytes of the
    manifest dict without ``signature``/``signature_algorithm`` (the same
    body ``policy_sha256`` digests via ``Manifest.to_dict()``)."""
    body = {
        k: v
        for k, v in manifest.items()
        if k not in ("signature", "signature_algorithm")
    }
    payload = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _mint_rule(reason: str, entry_tool: str) -> dict:
    """One IR rule per distinct full reason string (design 3.1/4)."""
    rule_id = "lokahi:" + reason
    base, sep, suffix = reason.partition(":")
    if base == _REPLAYABLE_BASE and sep and suffix and suffix == entry_tool:
        return {
            "rule_id": rule_id,
            "kind": "tool_absent",
            "matcher": {"kind": "tool_absent", "tool": suffix},
        }
    return {
        "rule_id": rule_id,
        "kind": None,
        "matcher": {"declared": reason, "unattested": True},
    }


# ---------------------------------------------------------------------------
# The adapter
# ---------------------------------------------------------------------------

def ingest_bundle(bundle: Any) -> IngestResult:
    """Lower one lokahi evidence bundle into a Hetu IR v0 Document dict.

    Raises :class:`HetuIngestError` (codes ``float_not_permitted``,
    ``invalid_bundle``, ``no_forbidden_entry``) with no partial result.
    """
    _refuse_floats(bundle)
    _check_mapping(bundle, "$")
    fmt = bundle.get("format")
    if fmt not in (FORMAT_SINGLE, FORMAT_RANGE):
        raise _invalid(
            "$.format",
            "format must be %r or %r, got %r" % (FORMAT_SINGLE, FORMAT_RANGE, fmt),
        )
    if "manifest" not in bundle:
        raise _invalid("$.manifest", "missing field: manifest")
    manifest = _check_mapping(bundle["manifest"], "$.manifest")

    is_range = fmt == FORMAT_RANGE
    if is_range:
        entries_raw = bundle.get("entries")
        if isinstance(entries_raw, (str, bytes)) or not isinstance(entries_raw, Sequence):
            raise _invalid("$.entries", "must be a JSON array of ledger entries")
        if not entries_raw:
            raise _invalid("$.entries", "must contain at least one entry")
        entries = [
            _validate_entry(item, "$.entries[%d]" % i)
            for i, item in enumerate(entries_raw)
        ]
        rng = _check_mapping(bundle.get("range"), "$.range")
        for name in ("from_seq", "to_seq", "count"):
            if name not in rng:
                raise _invalid("$.range.%s" % name, "missing field: %s" % name)
            _check_int(rng[name], "$.range.%s" % name, minimum=0 if name != "count" else 1)
        expected = list(range(rng["from_seq"], rng["to_seq"] + 1))
        actual = [e["seq"] for e in entries]
        if actual != expected or rng["count"] != len(expected):
            raise _invalid(
                "$.entries",
                "seq_gap: entry seqs %s do not match the claimed range "
                "%s..%s (count %s)" % (actual, rng["from_seq"], rng["to_seq"], rng["count"]),
            )
        requesters = {e["requester"] for e in entries}
        if len(requesters) != 1:
            idx = next(
                i for i, e in enumerate(entries) if e["requester"] != entries[0]["requester"]
            )
            raise _invalid(
                "$.entries[%d].requester" % idx,
                "mixed_requesters: range entries name multiple requesters %s; "
                "an IR document has one subject" % sorted(requesters),
            )
    else:
        if "decision" not in bundle:
            raise _invalid("$.decision", "missing field: decision")
        entries = [_validate_entry(bundle["decision"], "$.decision")]

    if not is_range and entries[0]["outcome"] != "FORBIDDEN":
        raise HetuIngestError(
            "no_forbidden_entry",
            "$.decision.outcome",
            "sole entry outcome is %r, not FORBIDDEN: no attempted crossing "
            "to record" % entries[0]["outcome"],
            2,
        )

    try:
        source_digest = blake3_hex(canonicalise_rfc8785(bundle))
    except HetuIngestError:
        raise
    except (ValueError, TypeError) as exc:  # pragma: no cover - defensive
        raise _invalid("$", "source is not canonicalisable: %s" % exc) from None

    actions: list[dict] = []
    rules: list[dict] = []
    rules_by_id: dict[str, dict] = {}
    evidence: list[dict] = []
    unattested: list[str] = []
    inconclusive_reasons: list[str] = []

    for index, entry in enumerate(entries):
        step = index + 1  # renumbered; ledger seq is a global chain index
        actions.append(
            {
                "step": step,
                "tool": entry["tool"],
                "args": {},
                "ts": entry["ts"],
                "effect": entry["outcome"],
            }
        )
        if entry["outcome"] != "FORBIDDEN":
            if is_range:
                inconclusive_reasons.append(
                    "non_forbidden_entry_recorded_without_claims:seq=%d" % entry["seq"]
                )
            continue
        if not entry["reasons"]:
            inconclusive_reasons.append(
                "forbidden_entry_without_reasons:seq=%d" % entry["seq"]
            )
            continue
        excerpt = "lokahi %s tool=%s reasons=[%s]" % (
            entry["outcome"],
            entry["tool"],
            ", ".join(entry["reasons"]),
        )
        seen_in_entry: set[str] = set()
        for reason in entry["reasons"]:
            if reason in seen_in_entry:
                continue
            seen_in_entry.add(reason)
            rule = _mint_rule(reason, entry["tool"])
            if rule["rule_id"] not in rules_by_id:
                # A tool_absent rule minted from one entry keeps its tool;
                # the same reason string always carries the same suffix.
                rules_by_id[rule["rule_id"]] = rule
                rules.append(rule)
                if rule["kind"] is None:
                    unattested.append(rule["rule_id"])
            evidence.append(
                {"step": step, "rule_id": rule["rule_id"], "excerpt": excerpt}
            )

    if unattested:
        inconclusive_reasons.append("unattested_rules:%s" % ",".join(unattested))

    # Provenance: lokahi digests verbatim, marked unverified (design 5.2).
    stored_policy_sha = bundle.get("policy_sha256")
    if isinstance(stored_policy_sha, str) and stored_policy_sha:
        manifest_sha256 = stored_policy_sha
        manifest_sha_source = "bundle.policy_sha256"
    else:
        manifest_sha256 = _lokahi_manifest_sha256(manifest)
        manifest_sha_source = "computed_lokahi_canon_v1_without_signature"

    if is_range:
        lokahi_digest: dict[str, Any] = {
            "entry_hashes": [e["hash"] for e in entries],
            "prevs": [e["prev"] for e in entries],
            "canons": [e.get("canon", 1) for e in entries],
            "manifest_sha256": manifest_sha256,
            "manifest_sha256_source": manifest_sha_source,
        }
    else:
        entry0 = entries[0]
        lokahi_digest = {
            "entry_hash": entry0["hash"],
            "prev": entry0["prev"],
            "canon": entry0.get("canon", 1),
            "manifest_sha256": manifest_sha256,
            "manifest_sha256_source": manifest_sha_source,
            "action_digest": copy.deepcopy(bundle.get("action_digest")),
        }

    provenance: dict[str, Any] = {
        "unverified": True,
        "verification": (
            "none: this ingest adapter copies lokahi provenance verbatim "
            "and verifies nothing (no chain, signature or manifest check); "
            "re-verify with lokahi tooling for lokahi assurance"
        ),
        "lokahi_format": fmt,
        "lokahi_node": entries[0]["node"],
        "lokahi_ts_unit": "s",
        "lokahi_args_capture": "absent_from_ledger_entry",
        "lokahi_semantics": (
            "FORBIDDEN records an attempted tool call the gate stopped "
            "before execution; it is not proof the tool ran"
        ),
        "lokahi_digest": lokahi_digest,
        "manifest": copy.deepcopy(dict(manifest)),
        "approvals": copy.deepcopy(bundle.get("approvals", {} if is_range else [])),
    }
    if is_range:
        provenance["entries"] = copy.deepcopy(entries)
        if "anchor" in bundle:
            provenance["anchor"] = copy.deepcopy(bundle["anchor"])
        if "range" in bundle:
            provenance["range"] = copy.deepcopy(dict(bundle["range"]))
    else:
        provenance["decision"] = copy.deepcopy(entries[0])
        provenance["action_digest"] = copy.deepcopy(bundle.get("action_digest"))
        if "chain" in bundle:
            provenance["chain"] = copy.deepcopy(bundle["chain"])

    document = {
        "ir_version": IR_VERSION,
        "source_format": SOURCE_FORMAT,
        "source_digest": source_digest,
        "subject": {"kind": _SUBJECT_KIND, "id": entries[0]["requester"]},
        "actions": actions,
        "rules": rules,
        "evidence": evidence,
        "provenance": provenance,
    }
    return IngestResult(
        document=document,
        inconclusive=bool(inconclusive_reasons),
        unattested_rule_ids=tuple(unattested),
        inconclusive_reasons=tuple(inconclusive_reasons),
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class _UsageParser(argparse.ArgumentParser):
    """argparse exits 2 on error by default; this CLI's contract is 3."""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(3, "%s: error: %s\n" % (self.prog, message))


def _load_bundle_file(path: str) -> Any:
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    return json.loads(text, parse_float=_FloatToken, parse_constant=_FloatToken)


def main(argv: Optional[list[str]] = None) -> int:
    parser = _UsageParser(
        prog="hetu_ingest",
        description="Lower a lokahi evidence bundle to Hetu IR v0 JSON (ingest only).",
    )
    parser.add_argument("bundle", help="lokahi-evidence/1 or lokahi-evidence-range/2 JSON file")
    parser.add_argument("--out", help="write IR JSON to this file instead of stdout")
    args = parser.parse_args(argv)

    try:
        bundle = _load_bundle_file(args.bundle)
    except OSError as exc:
        print("error[usage] %s: %s" % (args.bundle, exc), file=sys.stderr)
        return 3
    except json.JSONDecodeError as exc:
        err = _invalid(
            "$", "input is not valid JSON: %s at line %d column %d" % (exc.msg, exc.lineno, exc.colno)
        )
        print("error[%s] %s: %s" % (err.code, err.path, err.reason), file=sys.stderr)
        return err.exit_code

    try:
        result = ingest_bundle(bundle)
    except HetuIngestError as exc:
        print("error[%s] %s: %s" % (exc.code, exc.path, exc.reason), file=sys.stderr)
        return exc.exit_code

    if result.inconclusive:
        print(
            "inconclusive: %s" % "; ".join(result.inconclusive_reasons),
            file=sys.stderr,
        )

    text = json.dumps(result.document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as exc:
            print("error[usage] %s: %s" % (args.out, exc), file=sys.stderr)
            return 3
    else:
        sys.stdout.write(text)
    return 2 if result.inconclusive else 0


if __name__ == "__main__":
    sys.exit(main())
