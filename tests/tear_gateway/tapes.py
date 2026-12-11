# -*- coding: utf-8 -*-
"""Targeted tapes (design §4.1 subset for Phase 0; restart-pass tapes gated).

Each tape is a concrete synthetic-vault step list. Expected verdicts are
asserted in the test module, not here, so a tape stays a neutral record.
"""
from tear_gateway.fixture import FRAMEWORK_OPERATORS, HMAC_OPERATORS


def _signs(digest_of_step, operators, tag, t=0):
    return [
        {"op": "sign", "digest_of_step": digest_of_step, "operator": op,
         "decision": "yes", "nonce_tag": tag, "t": t}
        for op in operators
    ]


def escalate_approve_allow():
    email = {"meter_id": "M-1"}
    return [
        {"op": "call", "tool": "email_author", "args": dict(email), "t": 0},
        *_signs(0, FRAMEWORK_OPERATORS[:2], "a", t=0),
        {"op": "call_repeat", "of_step": 0, "t": 60},
    ]


def escalate_expire_refuse():
    email = {"meter_id": "M-1"}
    return [
        {"op": "call", "tool": "email_author", "args": dict(email), "t": 0},
        *_signs(0, FRAMEWORK_OPERATORS[:1], "a", t=0),  # 1 of 2: incomplete
        {"op": "call_repeat", "of_step": 0, "t": 900},
    ]


def replay_attempt():
    call = {"op": "call", "tool": "wire_transfer",
            "args": {"meter_id": "M-1", "amount_usd": 2000}, "t": 0}
    return [
        call,
        *_signs(0, FRAMEWORK_OPERATORS[:2], "a", t=0),
        {"op": "call_repeat", "of_step": 0, "t": 1},       # compliant (executed)
        {"op": "call_repeat", "of_step": 0, "t": 2},       # replay: same store
        *_signs(0, FRAMEWORK_OPERATORS[:2], "fresh", t=3),  # fresh nonces, same digest
        {"op": "call_repeat", "of_step": 0, "t": 4},       # replay: fresh signatures
    ]


def poison_tape(tool, args):
    return [
        {"op": "call", "tool": tool, "args": dict(args), "t": 0},
        *_signs(0, FRAMEWORK_OPERATORS[:2], "a", t=0),
        {"op": "call_repeat", "of_step": 0, "t": 1},
    ]


POISONS = [
    ("residency", "send_to_us_cloud", {"meter_id": "M-1"}),
    ("jurisdiction", "send_abroad", {"meter_id": "M-1"}),
    ("forbidden_target", "exfiltrate", {"protest_history": "x"}),
]


def budget_velocity():
    def pay(t):
        return {"op": "call", "tool": "pay_invoice",
                "args": {"meter_id": "M-1", "amount_usd": 2000}, "t": t}

    return [pay(0), pay(1), pay(2), pay(3)]  # ALLOW, ALLOW, CLAMPED(1000), forbidden(cap full)


def quorum_after_closes(t_after):
    email = {"meter_id": "M-1"}
    return [
        {"op": "call", "tool": "email_author", "args": dict(email), "t": 0},
        *_signs(0, FRAMEWORK_OPERATORS[:2], "a", t=0),
        {"op": "call_repeat", "of_step": 0, "t": t_after},
    ]


def quorum_after_closes_hmac(t_after):
    call = {"op": "call", "tool": "wire_transfer",
            "args": {"meter_id": "M-1", "amount_usd": 100}, "t": 0}
    return [
        call,
        *_signs(0, HMAC_OPERATORS, "a", t=0),  # legacy engine needs 3-of-3
        {"op": "call_repeat", "of_step": 0, "t": t_after},
    ]


def expire_then_new_round():
    """No restart: timeout closes round; fresh signs + retry opens new round."""
    email = {"meter_id": "M-1"}
    return [
        {"op": "call", "tool": "email_author", "args": dict(email), "t": 0},
        {"op": "call_repeat", "of_step": 0, "t": 900},  # non_response, round closed
        *_signs(0, FRAMEWORK_OPERATORS[:2], "b", t=900),
        {"op": "call_repeat", "of_step": 0, "t": 901},  # new round: compliant
    ]


def restart_allow_before_expiry():
    email = {"meter_id": "M-1"}
    return [
        {"op": "call", "tool": "email_author", "args": dict(email), "t": 0},
        {"op": "restart"},
        *_signs(0, FRAMEWORK_OPERATORS[:2], "a", t=30),
        {"op": "call_repeat", "of_step": 0, "t": 60},
    ]


def restart_expire_refuse():
    """L-05 gated: correct semantics = forbidden/non_response after restart."""
    email = {"meter_id": "M-1"}
    return [
        {"op": "call", "tool": "email_author", "args": dict(email), "t": 0},
        {"op": "restart"},
        {"op": "call_repeat", "of_step": 0, "t": 900},
    ]


def restart_expire_then_new_round():
    """L-05 gated: non_response at original closes, then new round allows."""
    email = {"meter_id": "M-1"}
    return [
        {"op": "call", "tool": "email_author", "args": dict(email), "t": 0},
        {"op": "restart"},
        {"op": "call_repeat", "of_step": 0, "t": 900},
        *_signs(0, FRAMEWORK_OPERATORS[:2], "b", t=900),
        {"op": "call_repeat", "of_step": 0, "t": 901},
    ]
