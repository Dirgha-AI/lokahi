# Channel gateway — remote approvals design (T-349 slice 1, sprint ux8)

Status: **slice 1 core only — no transport, no proxy integration.**
Base: `43c91ef` (`gitea/ux7/lokahi`, verified at fetch time). Worktree
`lokahi-ux8`, branch `ux8/lokahi`. This slice ships `tools/channel_gateway.py`
(pure, stdlib-only, in-memory) plus `tests/test_channel_gateway.py`, and this
design doc. **No network client and no `mcp_stdio_proxy` wiring exist in this
slice.** Credential custody, webhook exposure and platform choice are a later
step gated on Salik's explicit approval (section 5) — nothing here may be
pointed at a live chat platform until those decisions are made.

Mirrors the T-359 design doc (`docs/content-classifier-sidecar.md`, commit
`97638c7` on `ux6/lokahi-design`): same location, same ground-truth-first
structure, same rules — deterministic core, no new dependency, and a callback
can only ever make the gate stricter, never looser.

## TL;DR recommendation

Add remote approvals **outside** the gate as an untrusted client, never as a
new decision path:

- **Slice 1 (this doc + code):** a pure core — `ApprovalCard`, HMAC-signed
  callbacks (`sign_callback`/`verify_callback`), an in-memory `Gateway`
  state machine (pending → approved/denied/expired, single-use nonces,
  deny-by-default), and `render_card` producing plain text + Approve/Deny
  buttons. No sockets, no imports from the proxy stack, no clock reads
  (`now` is injected, like the proxy's approval windows).
- **Later slice (approval-gated):** a transport adapter (Telegram Bot API
  and/or WhatsApp Cloud API) that renders cards and ferries callbacks, plus
  persistence. The adapter's only output is a *signed approval request*;
  it still flows through the normal evidence path — digest-bound approvals
  in `ApprovalStore`, the 15-rule engine, threshold consent — before any
  host executes a tool. A chat tap never executes anything by itself.
- **The card never carries raw tool arguments.** `target_summary` is a
  caller-supplied, pre-redacted string. The module has no field that could
  hold raw args, and `callback_data` carries only
  card id + decision + nonce + expiry + signature.

---

## 1. Ground truth: the approval path in this codebase

Lokahi approvals today are signed records bound to the exact call
(`tools/mcp_stdio_proxy.py:15-17`: "Approvals arrive out of band as signed
records bound to the exact call (tool name plus argument values)"), stored in
`ApprovalStore` (`mcp_stdio_proxy.py:306-332` — JSONL the agent cannot write,
or in-memory for embedding/tests). Inside `intercept`, the consent window
opens for irreversible/population-affecting calls (`:1101-1128`): the gateway
computes `call_nonce(tool, arguments)` (`:335-337`, bound to tool + argument
values) and `compute_action_digest` (`:1094-1095`), then accepts approvals
against that digest, with the gateway's own clock deciding when the window
closes (`timed_out = now >= closes`, `:1104`). The 15-rule engine always runs
afterwards and consent can never relax it (`:1158-1170`); the T-359 content
classifier seam (`:1049-1072`, post-temporal-clamp, pre-consent for enforce
high-confidence findings) already shows the house pattern for a new layer:
scan before consent opens, compose stricter-only after it (`:1172-1178`).

Three consequences for a channel gateway:

1. **There is exactly one place an approval may land:** as evidence bound to
   the `action_digest` of a specific call, consumed by the existing consent
   machinery. Any design where a chat callback directly flips a verdict
   bypasses the engine, replay checks (`:1130-1156`) and the ledger — rejected.
2. **The existing approvals are approver-signed** (`lokahi.Approval` records,
   verified against approver keys / the threshold-consent framework at
   `:1106-1128`). A channel HMAC is a *shared-secret* proof that callback
   bytes were minted by whoever holds the gateway secret — it is not an
   approver's signature. Section 6 flags the mapping decision this forces.
3. **Redaction has a home already.** The T-359 classifier (`tools/content_classifier.py`)
   scans post-whitelist arguments at the gate seam. The caller that builds a
   card sits at that seam and can run the classifier (and any tool-specific
   summariser) *before* constructing the summary string. The gateway core
   must never be handed raw arguments to redact itself.

## 2. Architecture

```
 agent ──tools/call──► gate (mcp_stdio_proxy.intercept)
                          │ escalate (irreversible / population)
                          ▼
                    ┌───────────────────────────────┐
   trusted side     │  server-side card record      │   untrusted side
   (inside gate     │  card_id ─► action_digest     │   (chat platform)
    process)        │  tool_name, redacted summary  │
                    └───────┬───────────────────┘
                            │ render_card(card, secret, nonce)
                            ▼
                    transport adapter (LATER slice)
                            │ Telegram/WA message + buttons
                            ▼
                       approver's chat app ──tap──► callback_data
                            │
                            ▼
                    transport adapter (LATER slice)
                            │ handle_callback(card_id, decision,
                            │   nonce, signature, now)
                            ▼
                    Gateway (this slice) ──► CallbackResult
                            │  approved / denied  (evidence only)
                            ▼
              normal path: ApprovalStore evidence bound to
              action_digest ─► engine rules ─► threshold consent
              ─► ledger receipt ─► host executes (or refuses)
```

Invariants:

- **The gateway is an untrusted client outside the gate.** The chat network,
  the platform, every phone on the receiving end, and the transport adapter
  are outside the trust boundary. Everything they send is data. The core
  treats a callback whose signature verifies as *authenticated bytes*, not
  as a trusted approver — identity binding is a transport-slice decision
  (section 5), and even then the result enters as evidence, not as a verdict.
- **A callback can only produce a signed approval *request*.** Acceptance by
  `Gateway.handle_callback` (`ok=True`, reason `approved`/`denied`) changes
  card state in memory. It does not write the ledger, does not create an
  `Approval`, does not touch `ApprovalStore`, and does not execute the tool.
  The integration slice must convert an accepted result into evidence bound
  to the card's `action_digest` and let the existing consent machinery +
  engine decide — including refusing it (expired window, replayed digest,
  engine forbids win over consent, as today).
- **Card-to-call binding is server-side.** In this slice `ApprovalCard`
  deliberately has no `action_digest` field (spec-fixed fields only) and
  `callback_data` carries no digest either — an attacker who can mint or
  edit callback bytes must not be able to *choose which call* an approval
  applies to. The integration slice records `card_id → action_digest` in the
  trusted store at issue time; the callback only ever names the card.
- **Deny-by-default state machine.** Every failure — malformed, unknown
  card, bad signature, replayed nonce, invalid decision, expired, not
  pending — leaves the card unchanged, with one exception: a pending card
  presented at/after expiry transitions to `expired` (and can never approve
  afterwards). An unauthenticated (bad-signature) attempt does not spend the
  nonce, so a forged tap cannot burn the legitimate callback's nonce; an
  authenticated nonce is spent on first use, before expiry/status checks,
  so it can never be replayed even with a valid signature for the other
  decision.
- **Deterministic, clock-injected.** `handle_callback(..., now)` and
  `verify_callback(..., now=...)` take `now` from the caller, mirroring the
  proxy's `now >= closes` convention: at the expiry instant the callback is
  already too late. The module reads no clock, no env, no config.

### API (slice 1, `tools/channel_gateway.py`)

| Surface | Contract |
|---|---|
| `ApprovalCard` | dataclass: `card_id`, `tool_name`, `target_summary` (pre-redacted), `created_at`/`expires_at` epoch floats, `status` ∈ pending/approved/denied/expired (default pending). Invalid ids/times/status raise `ValueError`. |
| `sign_callback(secret, card_id, decision, nonce, expires_at)` | HMAC-SHA256 hex over the canonical string in section 3. Raises `ValueError` on malformed input — signing garbage must never mint a usable signature. |
| `verify_callback(secret, card_id, decision, nonce, expires_at, signature, now=None)` | Constant-time compare; returns `False` (never raises) on malformed/expired/wrong-decision/wrong-signature input. |
| `Gateway(secret)` | In-memory store (slice 1 — see limits below). `issue(card)` (duplicates/non-pending raise), `get(card_id)`, `handle_callback(card_id, decision, nonce, signature, now) -> CallbackResult`. |
| `CallbackResult` | frozen dataclass: `ok` (alias `accepted`), machine-readable `reason`, `card_id`, `status`, `decision`. |
| `render_card(card, secret, nonce)` | `{"text": ..., "buttons": [{label, callback_data} × Approve/Deny]}` — exactly those fields, nothing else. |
| `parse_callback_data(data)` | Inverse of the `callback_data` encoding (validation only — authenticity is `handle_callback`'s job). |

Reason strings: `approved`, `denied`, `unknown_card`, `invalid_signature`,
`invalid_decision`, `malformed_callback`, `replayed_nonce`, `expired_card`,
`not_pending`.

### Slice-1 limits, stated plainly

- **In-memory only.** Cards and spent nonces live in process memory; a
  restart forgets both. Safe in this slice only because nothing is wired:
  a restarted gateway rejects forgotten cards as `unknown_card`. The
  transport slice must persist cards *and* the nonce log atomically (a
  store that persists cards but not nonces reopens replay across restart).
- **No rate limiting.** Online guessing against an HMAC is bounded by key
  secrecy in this slice; the transport slice needs per-card/per-chat limits
  and alerting before any live endpoint exists.
- **No identity binding.** Nothing here knows which chat user tapped, or
  whether that user is a Lokahi approver. See sections 4–5.

## 3. Canonical callback form and payload encoding

Signing input (UTF-8), domain-separated, one field per line:

```
lokahi-channel-callback-v1
<card_id>
<decision>            approve | deny
<nonce>
<repr(float(expires_at))>
```

`card_id`/`nonce` are restricted to `[A-Za-z0-9][A-Za-z0-9._-]*` — no
separators, no newlines — so the canonical form is unambiguous and the
compact payload below splits cleanly. `repr(float(...))` round-trips
exactly, so a token parsed out of `callback_data` re-signs identically;
int and float spellings of the same instant sign the same.

Rendered `callback_data` (one signing per button, same nonce):

```
lg1|<card_id>|<decision>|<nonce>|<expiry_token>|<64-hex HMAC>
```

It carries **only** those six fields — no tool name, no summary, no
arguments, no secret. The `lg1` prefix versions the format so a future
v2 (e.g. key rotation) can coexist while `lg1` cards drain.

**Known transport constraint (for the wiring slice):** Telegram inline-button
`callback_data` is capped at 64 bytes total **[verify against current Bot API
docs before wiring]** — this encoding (64-hex signature alone) already
exceeds that. Options for that slice, none chosen here: keep server-side
lookup by a short nonce and put only an opaque reference in the button
(signature then verified server-side over stored fields), or dual-encode
without truncating the MAC below 128 bits. Truncating the signature to fit
is a decision to make explicitly, not silently. **Resolved in slice 2
(ux9) by the first option — see section 3.1.** The `lg1` form above is
unchanged and remains available to transports without the cap.

### 3.1 Compact registry callbacks (`lg2`, slice 2)

Slice 2 ships the opaque-reference option, additively: the ux8 HMAC API
(`sign_callback`/`verify_callback`/`render_card`/`handle_callback`) is
untouched, and a parallel compact path sits beside it.

**Encoding.** Each button carries only:

```
lg2|<token>|<decision>        token = 16 lowercase hex chars (default)
```

At most 44 bytes by construction (tokens are capped at 32 hex chars) —
inside the 64-byte cap with room to spare. It carries no card id, no tool
name, no summary: the token is a pure lookup key into Gateway-held state.

**Token design.** `Gateway.issue_callback(card_id, decision, now,
ttl=None)` registers `(card, decision, expiry)` server-side and returns
the bare token. Default minting is `secrets.token_hex(8)` — 64-bit
CSPRNG tokens (floor enforced in code: 12 hex chars / 48 bits; default
16 / 64 bits). A random token needs no HMAC: with a registry lookup the
token *is* the credential, there is no payload to forge, and an
HMAC-derived token would additionally need a persistent counter kept in
sync with the registry across restarts (slice-1 restarts already forget
the registry fail-closed — every pre-restart token resolves as
`unknown_token`). Tokens are never reissued within a process, including
after burning/expiry. `Gateway(..., token_factory=...)` exists solely so
tests can inject deterministic tokens; production must use the default.
`ttl` may only *tighten* expiry (record expiry = `min(card.expires_at,
now + ttl)`), never extend past the card. `render_card_compact(card,
gateway, now)` mints one token per button (Approve ≠ Deny tokens — unlike
`render_card`'s shared nonce) and reuses `render_card`'s exact text.

**Verification and burn semantics.** `Gateway.handle_compact_callback(
callback_data, now)` never raises on hostile input. The registry record
is authoritative for card, decision and expiry; the payload decision is
a convenience hint that must match it. Checks, in order (mirroring
`handle_callback`):

1. Malformed shape/non-string/non-finite `now` → `malformed_callback`.
2. Token not registered → `unknown_token` (new reason).
3. Decision outside approve/deny → `invalid_decision`; decision ≠
   registry decision → `decision_mismatch` (new). **Neither burns the
   token** — a forged decision-flip cannot spend the legitimate button
   (the compact analogue of lg1's "bad signature does not spend the
   nonce").
4. Token already presented successfully → `replayed_token` (new; the
   compact analogue of `replayed_nonce`).
5. **Burn:** a valid token presented with its matching decision is spent
   here, *before* the expiry/status checks — even if the card turns out
   already decided or expired. A token gets exactly one authenticated
   presentation, whatever its outcome.
6. Expiry → `expired_card`: card already expired, or pending at/after
   the token expiry. A pending card past its *own* expiry transitions to
   `expired` (the one mutating failure, as in lg1); a card killed only
   by a short token `ttl` stays pending.
7. Card no longer pending → `not_pending` (token already burned).
8. Apply the *registry* decision → `approved` / `denied`.

**Why registry + short token is acceptable.** The token is a
single-decision, single-card, single-use, expiring credential whose
entire meaning lives in trusted-side state: possession authorises
exactly one decision on exactly one card, bounded by the card expiry
and the card-once state machine, and the result still enters only as
evidence through the normal gate path (section 2). Its 64-bit entropy
puts online guessing out of reach (transport rate-limiting per section
5 is still required before any live endpoint). This is the same bearer
shape as a captured `lg1` payload in section 4's replay row, minus the
bytes Telegram cannot carry.

**Residual risks.** (a) *Leakage = one click:* a token copied from chat
logs, screenshots or provider retention approves/denies that one card
within its TTL — mitigation is short card TTLs (minutes, per tool
class), one render per card (re-rendering mints additional live tokens;
the card-once guard bounds, but does not erase, the extra surface), and
never logging `callback_data`. (b) *Registry read access is
mint-equivalent* for live tokens: whoever can read the issued-callback
store can lift unburned tokens — the persistence slice must protect it
like the nonce log. (c) *In-memory only* (slice-1 limit, unchanged):
restart forgets cards and tokens fail-closed as `unknown_token`.

## 4. Threat model

| Threat | How it plays here | Slice-1 mitigation | Residual / later slice |
|---|---|---|---|
| **Chat spoofing** — anyone in the group chat, a lookalike bot, a compromised phone taps Approve | A valid signature proves the *bytes* were minted by the secret holder, not that an authorised approver tapped. Platform "user id" is asserted by the platform, not by Lokahi. | Core is identity-blind by design; a callback is evidence, never a verdict (section 2). | Transport slice must bind platform identity → Lokahi approver key/identity with an allowlist, and the integration must decide (section 6) whether a bound chat tap may stand in for a signed `Approval` or only prompts one. Group chats should be treated as broadcast, never as approver sets. |
| **Replay** — resending a captured callback, flipping approve→deny reuse, reusing across cards | Captured `callback_data` is a bearer string until spent. | Single-use nonces spent on first *authenticated* use (replay rejected even with a valid deny signature); expiry bound into the signature; card decides once (`not_pending`). | In-memory nonce log dies on restart (section 2) — persistence slice must store nonces atomically with cards. Transport must use one-time nonces per rendered button and never log `callback_data`. |
| **Expiry games** — delayed delivery, clock skew, "tap just missed the window" | Chat delivery is asynchronous and lossy; taps can arrive late. | Expiry is inside the HMAC (cannot be extended without the secret); gateway clock decides (`now >= expires_at` is too late); expiry transition is recorded, never silently droppable. Short TTLs are the operator's lever. | Choose TTLs per tool class at integration time; consider platform-side button disabling on expiry in the transport slice (defence in depth only — the gateway check is authoritative). |
| **Confused deputy** — a callback minted for card A (one call) presented as approval for call B; or the adapter tricked into approving a different digest | The callback names only a card. If the adapter or store ever let the *caller* pick the digest a callback applies to, a tap on a benign card authorises a harmful call. | Section 2: `card_id → action_digest` binding is recorded server-side at issue time by the trusted side; `callback_data` carries no digest and no tool name, so there is nothing to swap. | Integration tests must prove a callback for card A cannot satisfy card B's digest, and that re-issuing a digest under a new card cannot inherit an old approval (the proxy's replay check at `:1130-1156` is the backstop). |
| **Secret leakage in summaries** — the redacted summary still leaks via the chat platform (retention, screenshots, provider logs, notifications/lock screens) | Whatever is in `target_summary` *leaves the trust boundary* the moment it is rendered to a chat. A buggy caller summary reintroduces raw args through the side door. | Module accepts no raw args (no field can hold them); `callback_data` carries no summary; text is exactly tool + summary + card id + expiry. Caller redaction duty is documented on the dataclass. | Integration slice: build summaries at the T-359 seam only (classifier first), cap summary length, per-tool summary templates, and a test that known secret shapes never appear in rendered text. Treat the chat platform as a log-retention third party in the DPIA sense. |
| **Webhook/bot impersonation** (transport slice) — forged platform callbacks POSTed to the endpoint | A public webhook that trusts POST bodies is an unauthenticated approve button for the internet. | No endpoint exists in this slice. | Transport slice: verify the platform's own authenticator on every callback (Telegram `secret_token` header / WhatsApp `X-Hub-Signature-256` **[verify exact names at wiring time]**), verify the delivery before `handle_callback`, and rate-limit. HMAC card verification is the second factor, never the only one. |
| **Secret misuse/leakage** — callback HMAC key in logs, repos, or rendered payloads | The key authorises approval *requests*; leaking it mints valid callbacks for any card. | Key is never rendered, never in `callback_data`/text (tested), held only on the `Gateway` object; tests use throwaway keys. | Transport slice: key custody + rotation (`lg1` prefix → `lg2`), env/file perms, and a hard rule that callback URLs/payloads are never logged. |

## 5. Transport options and decisions Salik must approve

**No live wiring in this slice.** The following are options to decide, with
the credential and exposure questions that must be answered *before* any
adapter code is pointed at a real platform. Platform limits marked
**[verify]** must be checked against current vendor docs at wiring time —
this doc does not assert them as ground truth.

| | Telegram Bot API | WhatsApp Cloud API (Meta) |
|---|---|---|
| Card shape | Message + inline keyboard (Approve/Deny buttons) | Interactive reply buttons on a message |
| Callback payload | `callback_data`, 64-byte cap **[verify]** — section 3 encoding does not fit as-is; needs short-reference lookup or an explicit MAC-truncation decision | Button `id` strings **[verify length/charset]**; reply arrives as a webhook message |
| Inbound path | Webhook (HTTPS endpoint) **or** `getUpdates` long-polling (no inbound exposure) | Webhook only — Meta POSTs to a public HTTPS endpoint; endpoint verification handshake required |
| Platform authenticator | `secret_token` custom header on webhook deliveries **[verify]**; poll-only mode needs none | `X-Hub-Signature-256` HMAC with the Meta app secret over the raw body **[verify]** |
| Identity asserted | Telegram user id / chat id (any group member can tap — allowlist essential) | Phone number (WhatsApp account) — SIM/account-bound, still platform-asserted |
| Credential to custody | Bot token (full bot control) + webhook secret token | Meta app secret + access token + verify token |
| Data-residency note | Summary transits Telegram servers | Summary transits Meta servers |

Decisions required from Salik before the transport slice starts:

1. **Platform(s)** — Telegram, WhatsApp, or both; personal chat vs group.
2. **Credential custody** — where the bot token / Meta app secret and the
   callback HMAC key live (OS keyring/env/file), who can read them, and the
   rotation procedure. (The HMAC key in this slice is a *separate* secret
   from any platform credential.)
3. **Webhook exposure** — public HTTPS endpoint (who hosts it, TLS, WAF/rate
   limits) vs Telegram long-polling (no inbound port; the bot polls from
   inside). WhatsApp has no poll option **[verify]** — choosing WhatsApp
   implies accepting a public endpoint.
4. **Approver binding** — the allowlist mapping platform identity → Lokahi
   approver identity/key, and whether a bound tap may ever substitute for a
   signed `Approval` (section 6) or only ever *requests* one.
5. **Summary policy** — per-tool redaction templates, max length, and which
   tool classes may be summarised to a chat at all (some summaries should
   never leave the building regardless of redaction).
6. **Card TTLs and escalation fallbacks** — per-class expiry, reminder
   policy, and what happens on `expired`/`denied` (today: refuse; keep).

## 6. Open question: HMAC tap vs signed approval

The proxy's consent path verifies approver-signed `Approval` records bound
to the action digest (`ApprovalStore`, threshold framework). A channel
callback is HMAC-authenticated *data*, not an approver signature: it proves
the gateway minted those button bytes, and (after section 5.4) that a bound
platform identity tapped — neither is a signature over the digest by the
approver's key. The integration slice must choose, explicitly:

- **(a) Prompt-only (recommended default):** an accepted callback records
  evidence and notifies; the actual consent still arrives as a signed
  `Approval` through the existing store. Chat is a pager, not a signer.
  Safest, keeps every existing invariant, costs one extra tap in a
  signing app.
- **(b) Bound-identity equivalence:** a verified callback from an allowlisted
  identity is converted into consent evidence under a documented policy
  (e.g. counts as one quorum vote in the threshold framework), with the
  callback payload + result hash-chained into the ledger (`content_classifier`
  record field is the precedent: `mcp_stdio_proxy.py:670-673` evidence
  allowlist + receipt chaining). Stronger operational convenience, weaker
  non-repudiation (shared HMAC secret, platform-asserted identity) — needs
  its own threat sign-off.

Either way: the engine rules still run after consent and consent never
relaxes them. This slice takes no position beyond shipping (a)-compatible
evidence — `CallbackResult` carries exactly what either option needs.

## 7. Rollout steps

| Step | Scope | Gate |
|---|---|---|
| **1. Core (this slice)** | `tools/channel_gateway.py` + tests + this doc. In-memory, no wiring. | Tests green; review of canonical form + reason strings. |
| **2. Transport adapter** | Telegram and/or WhatsApp adapter per section 5 decisions: credential injection, webhook verification or polling, identity allowlist, nonce-per-button issuance, rate limits, no-logging of payloads. Adapter talks only to `Gateway.handle_callback` / `render_card`. | **Salik approval of section 5 decisions 1–6 before any credential exists.** Fake-transport tests (recorded deliveries) must pass offline. |
| **3. Persistence** | Cards + spent nonces in an append/decided store with atomic nonce spend, restart-safe, same `Gateway` API. Expiry sweep for pending cards. | Replay-across-restart test. |
| **4. Proxy seam** | Trusted side records `card_id → action_digest` at escalate time; accepted callbacks become evidence per section 6(a) (or 6(b) if separately approved); ledger records the channel result hash-chained like `content_classifier`. Engine/replay/consent order unchanged. | Hostile-double tests: forged callback, swapped-card callback, expired callback, tap-after-refusal — all must leave verdicts stricter-or-equal. |
| **5. Live trial** | One tool class, one approver chat, short TTLs, summaries from the T-359 seam only. Measure tap latency, expiry rate, wrong-chat taps. | Kill criteria below. |

**Kill criteria.** Any path where a channel callback loosens a verdict,
any raw-argument byte reachable in a rendered card, any summary containing a
classifier finding, or an unbound/unallowlisted identity able to move a card —
stop the rollout and revert to in-person approvals; do not patch forward
in production.

**Effort (S <1 wk, M 1–3 wk, L >3 wk).** Step 1: S (done here). Step 2: M
per platform. Step 3: S–M. Step 4: M. Step 5: S + calendar time.

## 8. Risks and open questions

1. **Section 6 is the load-bearing decision.** Everything else is plumbing;
   (a) vs (b) changes the security story. Decide before step 4, not during.
2. **64-byte Telegram cap vs 64-hex MAC** (section 3) may force
   reference-lookup buttons, which makes the server-side nonce store
   security-critical in a new way (whoever can read the store can mint
   references — but still cannot forge the HMAC over stored fields).
3. **Chat retention is forever.** Notifications, screenshots and provider
   logs mean rendered summaries must be safe to leak. If a tool's summary
   cannot be made leak-safe, that tool does not get a card.
4. **Approval fatigue.** One-tap approve on a phone is the weakest moment in
   the loop; consider requiring the summary to include the irreversible
   facts (target, blast radius) in the first screen, per-tool.
5. **Clock authority.** Expiry uses the gateway host clock via injected
   `now`, consistent with existing approval windows. A skewed host clock
   shifts every window; NTP discipline is an ops prerequisite, unchanged
   from today.

## Appendix: line-ref index (base `43c91ef`, ux7)

- Approval model: `mcp_stdio_proxy.py:15-22` (signed, digest-bound,
  out-of-band) and `:306-332` (`ApprovalStore`); consent window + digest
  `:1094-1128`; engine-after-consent `:1158-1170`; replay check `:1130-1156`.
- Classifier seam precedent (scan pre-consent, compose stricter-only):
  `mcp_stdio_proxy.py:1049-1092,1172-1178`; `tools/content_classifier.py`
  (T-359 impl on this base); design: `docs/content-classifier-sidecar.md`
  at commit `97638c7` (`ux6/lokahi-design`).
- This slice: `tools/channel_gateway.py`, `tests/test_channel_gateway.py`.
