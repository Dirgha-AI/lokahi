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
- Unknown fields inside `subject`, `action` and `resource` are rejected. Unknown top-level fields are ignored for forward compatibility.

## Mapping to Lokahi

| AuthZEN field | Lokahi use |
|---|---|
| `subject.id` | Consumer identity for the existing tool ACL |
| `action.name` | Tool name |
| `action.properties` | Tool arguments, validated by the signed manifest |
| `resource` | Correlation metadata only; never merged into tool arguments |
| `context` | Correlation metadata only; never policy input |

The adapter calls `lokahi_ops.decide`, the same operation layer used by the Python API, MCP stdio, MCP Streamable HTTP and the CLIs. It does not implement a second policy path.

## Response

Allowed:

```json
{
  "decision": true,
  "context": {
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
| Malformed JSON or AuthZEN object | 400 |
| Missing/invalid bearer token | 401 |
| Missing `Content-Length` | 411 |
| Body over 1 MiB | 413 |
| `Content-Type` is not `application/json` | 415 |
| Gateway exception | 500 with `decision:false` |

When supplied, `X-Request-ID` is echoed in the response header and decision context. It is correlation data, not authentication or replay protection.

## Security boundary

- AuthZEN reuses the existing bearer/OAuth authentication path.
- Resource and context data cannot alter tool arguments or policy.
- The deterministic manifest, consent and receipt layers remain authoritative.
- The endpoint is single-node and serialized with MCP decisions, matching the existing HTTP gateway.
- Run behind TLS in deployment. The built-in server is HTTP only.

## Not implemented in this milestone

- `POST /access/v1/evaluations` batch evaluation
- Subject/resource/action search APIs
- PDP metadata discovery
- Draft COAZ-MCP, Access Request and Approval, and Obligations profiles

These are intentionally refused or absent rather than partially faked. Add them only with conformance tests against the final specification.
