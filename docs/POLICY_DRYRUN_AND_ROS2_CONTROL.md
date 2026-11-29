# Policy dry-run and ros2_control joint gate

Two pre-deployment tools and one hot-path adapter were added without adding a
runtime dependency. All three are pure Python; import time needs no `rclpy`,
`cryptography`, ROS binary or external service.

## `policy_diff(old, new)`

```python
from lokahi import policy_diff

report = policy_diff(old_manifest_dict, new_manifest_dict)
report["summary"]          # added / removed / loosened / tightened / modified / risk
report["loosened"]         # e.g. exceptions.safety_critical: REFUSE -> ALLOW, risk "elevated"
report["diff_digest"]      # RFC 8785 hash of the whole report
```

Rules are identified by stable ids (`tool:deploy_policy`, `forbidden:credentials`,
`envelope.max_joint_torque_nm`, ...), so reordering a manifest does not create a
phantom diff. A change that grants permission is always reported: `REFUSE ->
ALLOW` is `risk: "elevated"`, other loosenings are `moderate`, and tightenings
are `safe`.

CLI:

```
lokahi policy diff old.json new.json --key-file manifest.key --json
lokahi policy diff old.json new.json --key-file manifest.key --fail-on-elevated
```

`--fail-on-elevated` exits 1 so CI can block a deployment that loosens a rule.

## `simulate_batch(manifest, requests, ...)`

```python
from lokahi import Signer, simulate_batch

report = simulate_batch(
    manifest,                 # Manifest or dict
    "requests.jsonl",         # list, JSON text, JSONL text, or a path
    signer=Signer(key),
    now=1_900_000_000.0,      # pin time for a reproducible verdict
)
report["summary"]             # allowed / refused / escalated / rule_hits / latency_us p50,p99
report["results"]             # one verdict + reasons per request
report["summary_digest"]      # deterministic: excludes measured latency
```

No gateway, ledger, approval store, socket or actuator is touched. An unsigned
draft can be exercised with `verify_signature=False`; the report records
`signature_mode: "draft"`. CLI:

```
lokahi simulate manifest.json requests.jsonl --key-file manifest.key --json
lokahi simulate draft.json requests.jsonl --draft --now 1900000000
```

## `Ros2ControlSafetyGate`

```python
from vla.adapters.ros2_control_gate import Ros2ControlLimits, Ros2ControlSafetyGate

limits = Ros2ControlLimits(
    joint_names=("shoulder", "elbow"),
    min_rad=(-1.0, -1.0), max_rad=(1.0, 1.0),
    max_vel_rad_s=2.0, max_effort_nm=10.0,
    max_delta_rad=0.2, watchdog_timeout_ms=100.0,
    mode="clamp",                       # clamp | refuse | estop
)
gate = Ros2ControlSafetyGate(limits)
safe = gate.guard_joint_trajectory_point(point_msg, stamp_ns=stamp_ns)
```

`guard_float64_multiarray()` accepts `data` of length `n`, `2n` (`positions +
velocities`) or `3n` (`+ effort`). `check()` returns the full decision,
including exact per-joint violation deltas and `eval_us`. Modes:

- `clamp`: saturate to the boundary, return the safe command, audit the deltas.
- `refuse`: halt with the last known/current position, zero velocity and effort.
- `estop`: halt and latch; only `reset()` clears it. A watchdog expiry is an
  automatic E-STOP in every mode.

NaN/Inf, missing limits, mismatched array lengths, unknown joint names and
missing stamps fail closed. Every decision is appended to an RFC 8785 hash
chain; `gate.audit_record()` signs the head with Ed25519 when a signer and
`cryptography` are available, and `Ros2ControlAudit.verify(document,
public_key_hex=...)` checks both chain and signature.

Measured on this machine (6 joints, 1200 calls per path): clean commands
p50 ≈ 205 µs, p95 ≈ 500 µs; a worst-case clamp with 18 violations p50 ≈ 530 µs.
Both medians are below the 1 ms budget; OS scheduling produces occasional
outlier tails.
