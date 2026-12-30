# AuthZEN PDP

Lokahi implements the OpenID AuthZEN Authorization API 1.0 **Access Evaluation** endpoint:

```text
POST /access/v1/evaluation
Content-Type: application/json
Authorization: Bearer <token>
X-Request-ID: <optional correlation id>
```

The final specification is <https://openid.net/specs/authorization-api-1_0.html> (11 January 2026).

## Request

```json
{
  "subject": {"type": "workload", "id": "agent:support-bot"},
  "action": {
    "name": "read_meter",
    "properties": {"meter_id": "M-101"}
  },
  "resource": {"type": "tool", "id": "read_meter"},
  "context": {"source": "example-pdp-client"}
}
```

- `subject.type` and `subject.id` are required strings.
- `action.name` is the Lokahi tool name.
- `action.properties` is the exact tool-arguments object.
- `resource.type` and `resource.id` are required strings.
- `context` is an optional object.
- Unknown fields inside `subject`, `action`, `resource` and at the top level are ignored for forward compatibility (the spec's MUST-ignore rule); required attributes stay strictly validated.

## Mapping to Lokahi

| AuthZEN field | Lokahi use |
|---|---|
| `subject.id` | Consumer identity for the existing tool ACL |
| `action.name` | Tool name |
| `action.properties` | Tool arguments, validated by the signed manifest |
| `resource` | Correlation metadata only; never merged into tool arguments |
| `context` | Correlation metadata only; never policy input |

The adapter calls `lokahi_ops.decide`, the same operation layer used by the Python API, MCP stdio, MCP Streamable HTTP and the CLIs. It does not implement a second policy path.

## Trust model (read this before deploying)

Transport authentication (static bearer token or OAuth) authenticates the caller, and the evaluated principal is **bound to that authenticated identity** (SANC-306 / SW02):

- **Bound mode** is always the default: `principal_binding="auto"` resolves to `"bound"` whether or not a transport credential source is configured. With OAuth the evaluated principal must equal the token's `sub`; with a static token it must equal the `bearer_principals[token]` entry (default `bearer:<sha256(token)[:16]>`). A body `subject.id` that differs is refused with HTTP 403 `principal_mismatch` on `/access/v1/evaluation` and the planner route, and with a per-entry `decision: false` (`context.error = "principal_mismatch"`) in `/access/v1/evaluations`. A request with no authenticated transport principal is refused the same way, including when no credential source is configured. No gateway call, ledger entry or decision log is made for a refused principal. When the OAuth verifier accepts more than one issuer, the bound principal, PEP identity and consumer are qualified as `<issuer>#<sub>` / `<issuer>#<client_id>` so two issuers that reuse a subject or client id cannot collide; `trusted_pep_clients` entries must use the qualified form in that configuration.
- **Trusted PEP allowlists** (`trusted_pep_clients` for OAuth `client_id` values, `trusted_pep_tokens` for static bearer tokens) explicitly permit a PEP to assert a subject in bound mode. The response echoes both `context.consumer` (the evaluated principal) and `context.pep` (the authenticated caller), so an asserted subject is never silent.
- **SPIFFE workload identity** (`spiffe_trust_domains=[...]` with `tls_client_ca` and `tls_require_client_cert`): a mutual-TLS client certificate verified against the configured CA must carry exactly one `spiffe://` URI SAN in an allowed trust domain; the evaluated principal is that full SPIFFE ID (the TLS identity is bound, so an asserted body `subject.id` that differs is refused `principal_mismatch`). A certificate without a SPIFFE URI SAN, with more than one, or from another trust domain is refused 401 (`svid_uri_missing`, `svid_uri_ambiguous`, `svid_trust_domain_untrusted`). See `tools/lokahi_spiffe.py`.
- **PEP mode** (`principal_binding="pep"`) evaluates the body `subject.id` as asserted, as before; the response still echoes `context.pep` (the token fingerprint) so substitution is auditable. PEP mode is never selected implicitly: a deployment that needs the legacy asserted-subject behaviour must opt in explicitly with `principal_binding="pep"` or an authenticated PEP allowlist entry. Unauthenticated PEP mode is a compatibility option only; restrict it to a trusted loopback/network boundary. With a static shared token, token distribution and PEP hardening remain the trust boundary, so prefer per-caller credentials or OAuth with a dedicated PEP client where subjects matter.

The default/auto matrix is deliberately closed:

| Binding configuration | Authenticated transport identity | No transport identity |
|---|---|---|
| `principal_binding="auto"` | Bound; mismatch is refused | Refused `principal_mismatch`; never implicit PEP mode |
| `principal_binding="bound"` | Bound; a different subject requires an authenticated PEP allowlist entry | Refused `principal_mismatch` |
| `principal_binding="pep"` | Legacy body assertion after transport authentication | Legacy body assertion after explicit operator opt-in |

This matches the AuthZEN model: the PEP constructs the request, the PDP evaluates the subject, and a PEP that acts on behalf of end users is configured explicitly rather than trusted implicitly. PEP-on-behalf-of the transport credential itself is not supported on this endpoint.

## Response

Allowed:

```json
{
  "decision": true,
  "context": {
    "consumer": "agent:support-bot",
    "reasons": [],
    "action_digest": "...",
    "ledger_seq": 0,
    "ledger_hash": "...",
    "approval_status": "not_requested",
    "resource_type": "tool",
    "resource_id": "read_meter",
    "context_keys": ["source"],
    "request_id": "corr-42"
  }
}
```

Denied or escalated:

```json
{
  "decision": false,
  "context": {
    "reasons": ["tool_not_in_manifest:unknown_tool"],
    "approval_status": "refused",
    "resource_type": "tool",
    "resource_id": "unknown_tool",
    "context_keys": []
  }
}
```

A valid evaluation returns HTTP **200** even when the decision is `false`. Refusal, escalation, approval-required, passthrough uncertainty and gateway failure never become `decision: true`.

## Transport behavior

| Condition | HTTP status |
|---|---:|
| Valid evaluation | 200 |
| Malformed JSON or AuthZEN object (incl. empty body, excessive nesting) | 400 |
| Missing/invalid bearer token | 401 |
| Missing `Content-Length` | 411 |
| Body over 1 MiB | 413 |
| `Content-Type` is not `application/json` | 415 |
| Gateway exception | 500 with `decision:false` |

When supplied and valid, `X-Request-ID` is echoed in the response header on decision responses (200/500) and post-authentication errors (400/411/413/415), and in the decision context. It is not echoed on unauthenticated (401) responses, where it is not yet validated. It is correlation data, not authentication or replay protection.

## Security boundary

- AuthZEN reuses the existing bearer/OAuth authentication path.
- Resource and context data cannot alter tool arguments or policy.
- The deterministic manifest, consent and receipt layers remain authoritative.
- The endpoint is single-node and serialized with MCP decisions, matching the existing HTTP gateway.
- Run behind TLS in deployment. The built-in server now supports native TLS (`build_server(..., tls_certfile=..., tls_keyfile=...)`), optional mutual TLS (`tls_client_ca`, `tls_require_client_cert`, `client_cert_principals` fingerprint→principal), and HTTP Basic auth (`basic_auth_users`); a reverse proxy is still supported and recommended where it terminates TLS.

## Not implemented in this milestone

- `POST /access/v1/evaluations` batch evaluation
- Subject/resource/action search APIs
- PDP metadata discovery
- Draft COAZ-MCP, Access Request and Approval, and Obligations profiles

These are intentionally refused or absent rather than partially faked. Add them only with conformance tests against the final specification.
