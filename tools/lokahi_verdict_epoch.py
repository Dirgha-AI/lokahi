# -*- coding: utf-8 -*-
"""Multi-verdict verdict-chain epochs (gap G-23).

Extends ``lokahi_verdict_chain`` from one tool call per chain to an ordered
epoch of up to N calls anchored by one signed Merkle checkpoint:

* ``build_epoch_chain(tool_calls, manifest, signer, now=...)`` evaluates each
  call in order, builds a decision record, a receipt (``seq`` 0..N-1 chained
  through ``prev``), a verdict record and a Merkle inclusion proof per
  verdict, and one signed anchor checkpoint over the whole epoch.
* ``verify_epoch_chain(bundle, key)`` verifies every entry's links, replays
  the policy decision, verifies the receipt chain, every inclusion proof and
  the anchor. Truncation, reordering, deletion and insertion all fail closed
  with a named reason.
* ``verify_chain`` dispatches here for a bundle whose format is
  ``lokahi-verdict-chain-epoch/1``; single-call bundles keep the original
  ``lokahi-verdict-chain/1`` path.

Standard library only; hashes SHA-256, canonicalisation RFC 8785 JCS, the
same signer interface as ``lokahi_verdict_chain``.
"""
from __future__ import annotations

import os
import sys
from typing import Any, Iterable, Mapping, Sequence

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

import lokahi_verdict_chain as vc  # noqa: E402
from lokahi_verdict_chain import (  # noqa: E402
    ANCHOR_FORMAT,
    CHAIN_EPOCH_FORMAT,
    RECEIPT_GENESIS,
    ChainError,
    ChainReport,
    action_from_call,
    build_verdict_epoch,
    compute_action_digest,
    decision_hash,
    inclusion_proof,
    merkle_leaf_hash,
    normalize_tool_call,
    receipt_hash,
    replay_decision,
    verdict_hash,
    verify_inclusion,
)

__all__ = ["build_epoch_chain", "verify_epoch_chain", "EPOCH_BUNDLE_KEYS"]

EPOCH_BUNDLE_KEYS = frozenset({"format", "manifest", "entries", "anchor"})
ENTRY_KEYS = frozenset({"tool_call", "decision", "receipt", "verdict", "proof"})
MAX_EPOCH_ENTRIES = 1024


def _entry_error(index: int, message: str) -> str:
    return f"entry[{index}]:{message}"


def build_epoch_chain(
    tool_calls: Sequence[Mapping[str, Any]],
    manifest: Any,
    signer: Any,
    *,
    now: float,
    consents: Iterable[Any] = (),
    round_nonce: str = "",
    timed_out: bool = False,
    epoch: int = 0,
    prev_checkpoint: str = RECEIPT_GENESIS,
    require_bound_consent: bool = True,
) -> dict:
    """Run the policy engine over an ordered epoch and build one anchored chain.

    ``tool_calls`` must be a non-empty list. Each call gets its own decision,
    receipt (chained through ``seq``/``prev``), verdict and inclusion proof;
    one signed checkpoint anchors the ordered verdicts.
    """
    if not isinstance(tool_calls, (list, tuple)) or not tool_calls:
        raise ChainError("an epoch needs at least one tool call")
    if len(tool_calls) > MAX_EPOCH_ENTRIES:
        raise ChainError(f"an epoch may hold at most {MAX_EPOCH_ENTRIES} tool calls")
    if manifest.signature and not manifest.verify(signer):
        raise ChainError("manifest signature does not verify under the supplied signer")
    if not manifest.signature:
        raise ChainError("manifest must be signed before building a chain")
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ChainError("now must be a numeric Unix timestamp")
    ts = int(now)
    normalized_consents = vc._normalize_consents(consents)  # noqa: SLF001
    consent_objects = vc._consents_from_dicts(normalized_consents)  # noqa: SLF001

    entries: list[dict] = []
    verdicts: list[dict] = []
    receipts: list[dict] = []
    prev_receipt = RECEIPT_GENESIS
    for index, tool_call in enumerate(tool_calls):
        normalized_call = normalize_tool_call(tool_call, manifest)
        action = action_from_call(normalized_call, manifest)
        decision = vc.evaluate(
            manifest,
            action,
            consent_objects,
            signer=signer,
            now=ts,
            timed_out=bool(timed_out),
            round_nonce=round_nonce,
            require_bound_consent=require_bound_consent,
        )
        decision_record = vc._build_decision_record(  # noqa: SLF001
            normalized_call, manifest, decision, ts=ts,
            consents=normalized_consents, round_nonce=round_nonce,
            timed_out=timed_out, require_bound_consent=require_bound_consent,
        )
        receipt = vc._build_receipt(  # noqa: SLF001
            decision_record, signer, seq=index, prev=prev_receipt
        )
        verdict = vc._build_verdict(  # noqa: SLF001
            decision_record, receipt, epoch=epoch, ts=ts, seq=index
        )
        prev_receipt = receipt["hash"]
        receipts.append(receipt)
        verdicts.append(verdict)
        entries.append({
            "tool_call": normalized_call,
            "decision": decision_record,
            "receipt": receipt,
            "verdict": verdict,
        })

    anchor = build_verdict_epoch(
        verdicts, epoch=epoch, issued_at=ts, signer=signer,
        prev_checkpoint=prev_checkpoint,
        receipt_chain_head=receipts[-1]["hash"],
    )
    for index, entry in enumerate(entries):
        entry["proof"] = inclusion_proof(verdicts, index)
    return {
        "format": CHAIN_EPOCH_FORMAT,
        "manifest": vc._manifest_document(manifest),  # noqa: SLF001
        "entries": entries,
        "anchor": anchor,
    }


def _check_epoch_shape(bundle: Any, report: ChainReport) -> bool:
    if not isinstance(bundle, Mapping):
        report.add("format", False, "format_mismatch", "bundle is not a JSON object")
        return False
    if bundle.get("format") != CHAIN_EPOCH_FORMAT:
        report.add("format", False, "format_mismatch",
                   f"expected {CHAIN_EPOCH_FORMAT}, got {bundle.get('format')!r}")
        return False
    report.add("format", True, detail=CHAIN_EPOCH_FORMAT)
    unknown = sorted(set(bundle) - EPOCH_BUNDLE_KEYS)
    if unknown:
        report.add("epoch fields", False, "epoch:malformed",
                   "epoch bundle carries unexpected field(s): " + ", ".join(unknown))
    else:
        report.add("epoch fields", True, detail="no unexpected epoch fields")
    complete = True
    if not isinstance(bundle.get("manifest"), Mapping):
        report.add("link:manifest", False, "missing_link:manifest", "bundle has no manifest object")
        complete = False
    if not isinstance(bundle.get("anchor"), Mapping):
        report.add("link:anchor", False, "missing_link:anchor", "bundle has no anchor object")
        complete = False
    entries = bundle.get("entries")
    if not isinstance(entries, list) or not entries:
        report.add("link:entries", False, "missing_link:entries",
                   "an epoch bundle needs a non-empty entries list")
        complete = False
    else:
        if len(entries) > MAX_EPOCH_ENTRIES:
            report.add("entries size", False, "epoch:malformed",
                       f"epoch holds {len(entries)} entries (limit {MAX_EPOCH_ENTRIES})")
            complete = False
        for index, entry in enumerate(entries):
            if not isinstance(entry, Mapping):
                report.add(f"entry[{index}] link", False,
                           _entry_error(index, "missing_link:entry"),
                           "entry is not an object")
                complete = False
                continue
            missing = [link for link in ("tool_call", "decision", "receipt", "verdict", "proof")
                       if not isinstance(entry.get(link), Mapping)]
            if missing:
                report.add(f"entry[{index}] link", False,
                           _entry_error(index, f"missing_link:{missing[0]}"),
                           "entry is missing: " + ", ".join(missing))
                complete = False
    if complete:
        report.add("links", True,
                   detail=f"manifest, {len(entries)} entries, proof, anchor present")
    return complete


def _verify_entry(
    index: int,
    entry: Mapping[str, Any],
    manifest: Any,
    manifest_doc: Mapping[str, Any],
    policy_digest: str,
    verifier: Any,
    *,
    expected_seq: int,
    expected_prev: str,
    tree_size: int,
    merkle_root: str,
    epoch: int,
    report: ChainReport,
) -> tuple[dict | None, dict | None]:
    """Verify one entry's links. Returns (verdict, receipt) on a clean parse."""

    def add(check: str, passed: bool, reason: str = "", detail: str = "") -> None:
        report.add(f"entry[{index}] {check}", passed,
                   _entry_error(index, reason) if reason else "", detail)

    # ---- tool call -> action -------------------------------------------
    try:
        normalized_call = normalize_tool_call(entry["tool_call"], manifest)
        action = action_from_call(normalized_call, manifest)
        action_dict = vc._action_to_dict(action)  # noqa: SLF001
        tool_call_digest = vc._jcs_digest(normalized_call)  # noqa: SLF001
    except Exception as exc:  # noqa: malformed call fails closed
        add("tool call", False, "tool_call:malformed", str(exc))
        return None, None
    if entry["tool_call"] != normalized_call:
        add("tool call", False, "tool_call:tampered",
            "stored tool call does not match its normalised form")
        return None, None
    add("tool call", True, detail=tool_call_digest)

    decision = entry["decision"]
    if decision.get("tool_call_hash") != tool_call_digest:
        add("decision inputs", False, "tool_call:tampered",
            "decision.tool_call_hash does not match the tool call")
    else:
        add("decision inputs", True, detail="tool call hash matches")
    if decision.get("action") != action_dict:
        add("decision action", False, "decision:inputs_tampered",
            "decision.action does not match the tool call and manifest")
    else:
        add("decision action", True, detail="action matches tool call")
    round_nonce = decision.get("round_nonce", "")
    try:
        expected_action_digest = compute_action_digest(
            manifest, action, round_nonce if isinstance(round_nonce, str) else ""
        )
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        add("action digest", False, "decision:malformed", str(exc))
        return None, None
    if decision.get("action_digest") != expected_action_digest:
        add("action digest", False, "decision:action_digest_mismatch",
            "decision.action_digest does not recompute from manifest, action and nonce")
    else:
        add("action digest", True, detail=expected_action_digest[:12])
    if decision.get("policy_digest") != policy_digest:
        add("policy digest", False, "manifest:digest_mismatch",
            "decision.policy_digest does not match the manifest")
    else:
        add("policy digest", True, detail=policy_digest[:12])

    # ---- decision integrity and replay ---------------------------------
    stored_decision_hash = decision.get("decision_hash")
    try:
        recomputed_decision_hash = decision_hash(decision)
    except Exception as exc:  # noqa
        add("decision hash", False, "decision:malformed", str(exc))
        return None, None
    if stored_decision_hash != recomputed_decision_hash:
        add("decision hash", False, "decision:hash_mismatch",
            "decision hash does not recompute from the decision record")
    else:
        add("decision hash", True, detail=recomputed_decision_hash[:12])
    if not isinstance(stored_decision_hash, str) or len(stored_decision_hash) != 64:
        add("decision hash format", False, "decision:hash_mismatch",
            "decision hash is not 64 hex chars")

    sub_bundle = {
        "tool_call": entry["tool_call"],
        "manifest": manifest_doc,
        "decision": decision,
    }
    try:
        replayed = replay_decision(sub_bundle, verifier)
    except Exception as exc:  # noqa: replay failure fails closed
        add("decision replay", False, "decision:replay_failed", str(exc))
        replayed = None
    if replayed is not None:
        if (replayed.get("decision") != decision.get("decision")
                or replayed.get("decision_hash") != stored_decision_hash):
            add("decision replay", False, "decision:replay_mismatch",
                "policy engine replay does not reproduce the stored decision")
        else:
            add("decision replay", True, detail="engine replay matches")

    # ---- receipt --------------------------------------------------------
    receipt = entry["receipt"]
    try:
        recomputed_receipt_hash = receipt_hash(receipt)
    except Exception as exc:  # noqa
        add("receipt hash", False, "receipt:malformed", str(exc))
        return None, None
    if receipt.get("hash") != recomputed_receipt_hash:
        add("receipt hash", False, "receipt:hash_mismatch",
            "receipt hash does not recompute from its body")
    else:
        add("receipt hash", True, detail=recomputed_receipt_hash[:12])
    if (receipt.get("v") != vc.RECEIPT_FORMAT_VERSION
            or receipt.get("kind") != vc.RECEIPT_KIND):
        add("receipt envelope", False, "receipt:malformed",
            "receipt v/kind is not the expected receipt envelope")
    else:
        add("receipt envelope", True, detail=f"v{vc.RECEIPT_FORMAT_VERSION}/{vc.RECEIPT_KIND}")
    receipt_unknown = sorted(
        set(receipt) - {"v", "seq", "prev", "kind", "payload", "hash", "sig"}
    )
    if receipt_unknown:
        add("receipt fields", False, "receipt:malformed",
            "receipt carries unexpected field(s): " + ", ".join(receipt_unknown))
    else:
        add("receipt fields", True, detail="no unexpected receipt fields")
    if receipt.get("seq") != expected_seq or receipt.get("prev") != expected_prev:
        add("receipt chain", False, "receipt:chain_broken",
            f"receipt seq/prev is not {expected_seq}/{expected_prev}")
    else:
        add("receipt chain", True, detail=f"seq {expected_seq} chained on prev")

    payload = receipt.get("payload") if isinstance(receipt.get("payload"), Mapping) else {}
    summary = decision.get("decision") if isinstance(decision.get("decision"), Mapping) else {}
    binding_problems = []
    expected_payload = {
        "action": decision.get("action"),
        "decision": summary,
        "decision_hash": stored_decision_hash,
        "rule_ids": summary.get("rule_ids"),
        "timestamp": decision.get("timestamp"),
        "tool_call_hash": decision.get("tool_call_hash"),
        "action_digest": decision.get("action_digest"),
        "policy_digest": decision.get("policy_digest"),
    }
    for field_name, expected in expected_payload.items():
        if payload.get(field_name) != expected:
            binding_problems.append(field_name)
    if binding_problems:
        add("receipt decision binding", False, "receipt:decision_binding_mismatch",
            "receipt payload disagrees on: " + ", ".join(sorted(binding_problems)))
    else:
        add("receipt decision binding", True,
            detail="action, decision, rule_ids, timestamp and hashes bind")

    sig_ok = vc._verify_signature(  # noqa: SLF001
        verifier, vc.RECEIPT_DOMAIN,
        {k: receipt.get(k) for k in ("v", "seq", "prev", "kind", "payload", "hash")},
        receipt.get("sig"),
    )
    add("receipt signature", sig_ok,
        "receipt:signature_invalid" if receipt.get("sig") else "receipt:signature_missing",
        "receipt signature verifies" if sig_ok else "receipt signature does not verify")

    # ---- verdict --------------------------------------------------------
    verdict = entry["verdict"]
    try:
        recomputed_verdict_hash = verdict_hash(verdict)
    except Exception as exc:  # noqa
        add("verdict hash", False, "verdict:malformed", str(exc))
        return None, None
    if verdict.get("verdict_hash") != recomputed_verdict_hash:
        add("verdict hash", False, "verdict:hash_mismatch",
            "verdict hash does not recompute from the verdict record")
    else:
        add("verdict hash", True, detail=recomputed_verdict_hash[:12])
    if verdict.get("format") != vc.VERDICT_FORMAT:
        add("verdict format", False, "verdict:malformed", "unexpected verdict format")
    else:
        add("verdict format", True, detail=vc.VERDICT_FORMAT)
    if verdict.get("epoch") != epoch:
        add("verdict epoch", False, "verdict:epoch_mismatch",
            "verdict epoch does not match the anchor epoch")
    else:
        add("verdict epoch", True, detail=str(epoch))
    if verdict.get("receipt_hash") != receipt.get("hash") or verdict.get("seq") != expected_seq:
        add("verdict receipt binding", False, "verdict:receipt_binding_mismatch",
            "verdict does not bind the receipt hash and sequence")
    else:
        add("verdict receipt binding", True, detail="receipt hash bound")
    verdict_binding = {
        "decision_hash": stored_decision_hash,
        "tool_call_hash": decision.get("tool_call_hash"),
        "action_digest": decision.get("action_digest"),
        "policy_digest": decision.get("policy_digest"),
        "verdict": summary.get("verdict"),
        "outcome": summary.get("outcome"),
        "on_fail": summary.get("on_fail"),
        "rule_ids": summary.get("rule_ids"),
        "timestamp": decision.get("timestamp"),
    }
    verdict_problems = [
        field_name for field_name, expected in verdict_binding.items()
        if verdict.get(field_name) != expected
    ]
    if verdict_problems:
        add("verdict decision binding", False, "verdict:decision_binding_mismatch",
            "verdict disagrees on: " + ", ".join(sorted(verdict_problems)))
    else:
        add("verdict decision binding", True,
            detail="decision hash and decision fields bound")

    # ---- Merkle inclusion ----------------------------------------------
    proof = entry["proof"]
    try:
        expected_leaf = merkle_leaf_hash(verdict)
    except Exception as exc:  # noqa
        add("verdict leaf", False, "verdict:leaf_mismatch", str(exc))
        expected_leaf = ""
    if proof.get("leaf_hash") != expected_leaf:
        add("verdict leaf", False, "verdict:leaf_mismatch",
            "proof leaf hash does not match the verdict record")
    else:
        add("verdict leaf", True, detail=expected_leaf[:12])
    proof_unknown = sorted(
        set(proof) - {"leaf_hash", "leaf_index", "tree_size", "audit_path"}
    )
    if proof_unknown:
        add("proof fields", False, "verdict:inclusion_invalid",
            "proof carries unexpected field(s): " + ", ".join(proof_unknown))
    else:
        add("proof fields", True, detail="no unexpected proof fields")
    if not isinstance(proof.get("audit_path"), list):
        add("verdict inclusion", False, "verdict:inclusion_invalid",
            "proof audit_path must be a list")
    elif proof.get("leaf_index") != index or proof.get("tree_size") != tree_size:
        add("verdict inclusion", False, "verdict:inclusion_invalid",
            f"proof must name leaf {index} of a {tree_size}-leaf tree")
    else:
        inclusion_ok = False
        try:
            inclusion_ok = verify_inclusion(
                expected_leaf, index, tree_size, proof.get("audit_path", []), merkle_root
            ) if expected_leaf else False
        except Exception:  # noqa
            inclusion_ok = False
        if not inclusion_ok:
            add("verdict inclusion", False, "verdict:inclusion_invalid",
                "verdict leaf does not reproduce the anchor Merkle root")
        else:
            add("verdict inclusion", True, detail=f"leaf {index} of tree size {tree_size}")
    return verdict, receipt


def verify_epoch_chain(bundle: Any, key: Any = None) -> ChainReport:
    """Verify an ordered multi-verdict epoch bundle offline."""
    report = ChainReport()
    if not _check_epoch_shape(bundle, report):
        return report
    if key is None:
        report.add("verification key", False, "missing_verification_key",
                   "a verification key is required to verify signatures and replay the decision")
        return report
    try:
        verifier = vc._load_verifier(key)  # noqa: SLF001
    except ChainError as exc:
        report.add("verification key", False, "invalid_verification_key", str(exc))
        return report

    # ---- manifest -------------------------------------------------------
    try:
        manifest = vc._manifest_from_bundle(bundle["manifest"])  # noqa: SLF001
    except Exception as exc:  # noqa: malformed manifest fails closed
        report.add("manifest", False, "manifest:malformed", str(exc))
        return report
    try:
        manifest_sig_ok = bool(manifest.signature) and bool(
            verifier.verify(vc.canonical(vc._manifest_body(manifest)), manifest.signature)  # noqa: SLF001
        )
    except (ValueError, TypeError, KeyError, AttributeError):
        manifest_sig_ok = False
    report.add("manifest signature", manifest_sig_ok,
               "manifest:signature_invalid",
               "manifest signature verifies" if manifest_sig_ok
               else "manifest signature does not verify")
    if not manifest_sig_ok:
        return report
    manifest_doc = vc._manifest_document(manifest)  # noqa: SLF001
    if bundle["manifest"] != manifest_doc:
        report.add("manifest", False, "manifest:malformed",
                   "stored manifest does not match its normalised form")
        return report
    policy_digest = vc._jcs_digest(vc._manifest_body(manifest))  # noqa: SLF001

    # ---- anchor baseline (structure checked before entries) ------------
    anchor = bundle["anchor"]
    if anchor.get("format") != ANCHOR_FORMAT:
        report.add("anchor format", False, "anchor:malformed", "unexpected anchor format")
        return report
    report.add("anchor format", True, detail=ANCHOR_FORMAT)
    entries = bundle["entries"]
    expected_size = len(entries)
    anchor_root = anchor.get("merkle_root")
    epoch = anchor.get("epoch")
    if isinstance(epoch, bool) or not isinstance(epoch, int):
        report.add("anchor epoch", False, "anchor:malformed", "anchor epoch is not an integer")
        return report

    # ---- entries --------------------------------------------------------
    verdicts: list[dict] = []
    receipts: list[dict] = []
    prev_receipt = RECEIPT_GENESIS
    for index, entry in enumerate(entries):
        verdict, receipt = _verify_entry(
            index, entry, manifest, manifest_doc, policy_digest, verifier,
            expected_seq=index, expected_prev=prev_receipt,
            tree_size=expected_size, merkle_root=anchor_root,
            epoch=epoch, report=report,
        )
        if verdict is None or receipt is None:
            continue
        verdicts.append(verdict)
        receipts.append(receipt)
        prev_receipt = receipt["hash"]

    # ---- anchor ---------------------------------------------------------
    try:
        recomputed_checkpoint_hash = vc._anchor_hash(anchor)  # noqa: SLF001
    except Exception as exc:  # noqa
        report.add("anchor hash", False, "anchor:malformed", str(exc))
        return report
    if anchor.get("checkpoint_hash") != recomputed_checkpoint_hash:
        report.add("anchor hash", False, "anchor:checkpoint_hash_mismatch",
                   "checkpoint hash does not recompute from the anchor body")
    else:
        report.add("anchor hash", True, detail=recomputed_checkpoint_hash[:12])
    if anchor.get("tree_size") != expected_size:
        report.add("anchor tree size", False, "anchor:tree_size_mismatch",
                   f"anchor commits to tree_size {anchor.get('tree_size')!r}, bundle has {expected_size} entries")
    else:
        report.add("anchor tree size", True, detail=f"tree_size {expected_size}")
    try:
        expected_verdicts_digest = vc._jcs_digest(verdicts)  # noqa: SLF001
    except Exception:  # noqa
        expected_verdicts_digest = ""
    if anchor.get("verdicts_digest") != expected_verdicts_digest:
        report.add("anchor verdicts digest", False, "anchor:verdicts_digest_mismatch",
                   "anchor verdicts digest does not match the verdict array")
    else:
        report.add("anchor verdicts digest", True, detail=expected_verdicts_digest[:12])
    try:
        expected_root = vc.merkle_root([merkle_leaf_hash(v) for v in verdicts])
    except Exception:  # noqa
        expected_root = ""
    if anchor.get("merkle_root") != expected_root:
        report.add("anchor merkle root", False, "anchor:root_mismatch",
                   "verdict leaves do not reproduce the anchor Merkle root")
    else:
        report.add("anchor merkle root", True, detail=str(expected_root)[:12])
    if not verdicts or anchor.get("head_verdict_hash") != verdicts[-1]["verdict_hash"]:
        report.add("anchor head", False, "anchor:head_mismatch",
                   "anchor head verdict hash does not match the last verdict")
    else:
        report.add("anchor head", True, detail="head verdict bound")
    if "receipt_chain_head" not in anchor:
        report.add("anchor receipt head", False, "anchor:receipt_head_mismatch",
                   "epoch anchor is missing receipt_chain_head")
    elif not receipts or anchor.get("receipt_chain_head") != receipts[-1]["hash"]:
        report.add("anchor receipt head", False, "anchor:receipt_head_mismatch",
                   "anchor receipt chain head does not match the last receipt")
    else:
        report.add("anchor receipt head", True, detail="receipt chain head bound")
    anchor_doc = {k: anchor.get(k) for k in anchor if k not in ("signature",)}
    anchor_sig_ok = vc._verify_signature(  # noqa: SLF001
        verifier, vc.ANCHOR_DOMAIN, anchor_doc, anchor.get("signature")
    )
    report.add("anchor signature", anchor_sig_ok,
               "anchor:signature_invalid" if anchor.get("signature") else "anchor:signature_missing",
               "anchor signature verifies" if anchor_sig_ok
               else "anchor signature does not verify")
    return report
