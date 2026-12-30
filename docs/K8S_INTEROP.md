# Kubernetes admission and Envoy ext_authz adapters (G-37)

`tools/lokahi_interop.py` adapts Kubernetes `ValidatingAdmissionWebhook` and
Envoy HTTP `ext_authz` requests onto `lokahi_ops.decide` — the same operation
layer used by the Python API, MCP stdio/HTTP and the CLIs. The adapters fail
closed: a request that does not name a tool or carries malformed arguments is
refused with a named reason, never allowed.

## Kubernetes admission

Annotate the object with the tool to call and its JSON arguments:

```yaml
metadata:
  annotations:
    lokahi.dirgha.ai/tool: read_meter
    lokahi.dirgha.ai/arguments: '{"meter_id": "M-1"}'
    lokahi.dirgha.ai/subject: agent:deploy-bot
```

`admission_review(review, gateway)` takes an `admission.k8s.io/v1`
`AdmissionReview` and returns the matching response with `allowed`, a status
message, and `auditAnnotations` (`lokahi.tool`, `lokahi.verdict`,
`lokahi.reason`, `lokahi.action_digest`, `lokahi.ledger_seq`). A missing
annotation, malformed JSON arguments, or an unlisted tool is `allowed: false`.

## Envoy ext_authz HTTP

Point an Envoy `ext_authz` HTTP filter at a small host shim around the adapter
(or call the same function from the gateway process). The check request reads
headers:

* `x-lokahi-tool` — the tool name (required),
* `x-lokahi-arguments` — optional JSON object of arguments,
* `x-lokahi-subject` — optional subject (falls back to Envoy
  `attributes.source.principal`).

`ext_authz_check(check, gateway)` returns `{"ok", "allowed", "status",
"headers", "body"}`: `200` when allowed and `403` when refused, with
`x-lokahi-verdict`, `x-lokahi-reason` and `x-lokahi-action-digest` headers.

## Not included

A standalone gRPC `ext_authz` server and an in-cluster admission server binary
are not shipped; the functions above are the adapters those servers wrap.
