# The Lokahi VLA gate

This document describes the VLA gate in Lokahi **v1.3.4**: `tools/vla/` is in the tree and `lokahi.__version__` reads `1.3.4`. The gate is a draft integration surface — nothing described here is safety-rated, benchmarked on hardware, or certified.

It is written for two readers. An integrator needs to know what the gate guarantees, in what order, and what it expects to be handed. An underwriter needs to know where the guarantees stop. The last two sections exist for the second reader and are not marketing copy.

## What the gate is

`LokahiVLAGate` sits between a Vision-Language-Action policy and an actuator. The policy proposes a *chunk* — a short sequence of setpoints the controller will stream — and the gate decides, before the first setpoint moves, whether the chunk may execute as written, may execute truncated, or must not execute at all. It decides inside the control period, from data the controller already has, with no learned component of its own.

Two properties matter more than any individual check.

**One source of truth per physical limit.** Force, torque and workspace ceilings are read from the manifest's existing `physical_envelope`. The `physical_vla` section is *refused* if it restates one — `VLAManifestError: may not restate envelope limits`. Two copies of a force ceiling is the failure this module exists to prevent, so the loader will not let you create one.

**Fail closed on the configuration.** An unsigned, unverifiable, unparseable, expired-per-your-verifier, unknown-keyed or out-of-range section never falls back to a default: `load_physical_vla` raises and the gate is never constructed. A handful of *timing* keys are defaulted rather than required — `control_period_ms`, `max_gate_eval_us`, the recovery step and the dynamic keep-out count — and each default is the inert direction; an unrecognised key is an error, never a silent fallback. **There is no "gate with no bounds"**: a section declaring none of `workspace_aabb`, `keep_out_aabbs` and `keep_out_shapes` is refused with `VLAManifestError: no_bounds`, because a gate whose geometry step has nothing to test returns `COMPLIANT` for a chunk arbitrarily far outside any workspace.

## Flow

```mermaid
flowchart TB
    subgraph IN["inputs, every control period"]
        O["obs_ts_ns<br/>when the observation was taken"]
        N["now_ts_ns<br/>gate clock"]
        S["robot_state<br/>ee_pos · ee_quat · joint_pos"]
        A["action_chunk<br/>setpoints with duration_ms"]
        W["wrench, optional<br/>force_n · torque_nm"]
    end

    subgraph G["LokahiVLAGate.evaluate_step — nine ordered checks"]
        direction TB
        C1["1 latch"] --> C2["2 clock"] --> C3["3 structural"] --> C4["4 freshness"]
        C4 --> C5["5 watchdog"] --> C6["6 geometry"] --> C7["7 kinematics"]
        C7 --> C8["8 wrench"] --> C9["9 budget"]
    end

    IN --> G
    G --> R["VLADecisionResult<br/>verdict · state · safe_action · violated_invariants<br/>margins · recovery_hint · gate_eval_us"]
    R --> I["actuator_interlock projection<br/>pass | safe_mechanical_hold | normal_retract"]
    R --> D["to_decision() → lokahi.Decision"]
    I --> F["FailSecureManager<br/>owns secure state, privilege token, re-arm"]
    D --> L["Ledger.append / append_event<br/>SHA-256 hash chain"]
    L --> E["lokahi_evidence verifier"]
```

The gate has no I/O and no clock of its own beyond `perf_counter_ns` for its budget. Timestamps are arguments. That is what makes one step reproducible from an episode log.

## The nine checks, in order

The order is normative and cheap-first, the same discipline as the fifteen rules in `lokahi.evaluate`: anything that makes the action *meaningless* is decided before anything that merely makes it *unsafe*. Checks 2 through 8 accumulate violations rather than returning at the first one; check 1 is the only short circuit. After all checks run, the most severe action configured for the classes that fired is selected.

| # | Check | What it reads | Why it comes here |
|---|---|---|---|
| 1 | **latch** | `gate.state == E_STOP` | Once an E-class violation has fired, no later input can be trusted. Refusing here costs one comparison, and a latched gate cannot be argued out of its latch by a well-formed chunk. Returns `FORBIDDEN` / `e_stop_latched`. |
| 2 | **clock** | `now_ts_ns`, `obs_ts_ns` against the last `now_ts_ns` | Every age below is a subtraction of these two numbers. A backwards clock turns freshness into nonsense and a future observation turns it negative, so monotonicity is settled before any age is computed. |
| 3 | **structural** | chunk shape, `ee_pos` length 3, finite numbers, `\|q\| = 1 ± 1e-6`, joint vector shape | If the geometry cannot be computed, no later check means anything. A non-unit quaternion makes the rotation angle a fiction; NaN makes every comparison false in the permissive direction. |
| 4 | **freshness** | `obs_ts_ns`, and each element's `duration_ms` | A command for a world that has moved on is the characteristic VLA failure: slow inference on a fast robot. Age is per element — element *i* is `(now − obs) + Σ duration of elements before it` — so the tail of a long chunk dies before the head. |
| 5 | **watchdog** | `now_ts_ns` minus the last completed step | A gap means the pipeline stalled and then resumed. Silence denies in Lokahi, so a resumed step after a long gap is refused rather than executed as if nothing happened. |
| 6 | **geometry** | `ee_pos`, `workspace_aabb`, `keep_out_aabbs`, `tool_radius_m` | The whole polyline from the current pose through every setpoint is swept, not just its vertices. A keep-in region is convex, so all vertices inside implies all of it inside; a keep-out region is not, so each consecutive pair gets a slab test — otherwise a chunk can pass straight through an obstacle with both endpoints legal. |
| 7 | **kinematics** | per-step displacement, geodesic quaternion angle, `joint_limits` | A per-setpoint bound is what the controller will actually execute. Checking the chunk's endpoint alone would let a loop pass any endpoint test while bending further mid-chunk. This is the one check decided as a CBF-QP with a certificate (next section); the other eight are unchanged and carry none. |
| 8 | **wrench** | `wrench.force_n`, `wrench.torque_nm` against `physical_envelope` | Contact is the one channel where the world pushes back. It is measured, not predicted, so it is checked last among the physical quantities and its margin can legitimately be negative. |
| 9 | **budget** | `gate_eval_us` against `max_gate_eval_us` | A gate that cannot answer within the control period must not answer "allowed". Overrun rewrites the result to `FORBIDDEN` / `SOFT_STOP` with reason `budget_exceeded`, the same pattern the WASM preflight uses. |

Two details the code relies on and a reviewer should check against it: a three-axis force is compared by its L2 norm (`_scalar_or_norm`), and the rotation angle is `2·acos|q₁·q₂|`, so `q` and `−q` are the same rotation, as they should be.

## The one certifiable check: kinematics as a CBF-QP

Checks 1–6 and 8–9 are hand-written comparisons and sweeps, read as a design argument. Check 7 (kinematics) is decided differently: per setpoint it is one quadratic program in the CBFKit form — minimise departure from the nominal control subject to control-barrier rows and input bounds — and the QP's solution is attached to the result as `result.cbf_certificate`. The formulation (zeroing CBF condition `L_f h + L_g h·u + α(h) ≥ 0` with linear class-K `α(h) = αh`) follows CBFKit (BSD-3-Clause, arXiv:2404.07158), vendored minimally in `tools/vla/cbf_qp.py` with the licence header in the file and an entry in `NOTICE`/`CREDITS.md`; CBFKit's JAX solver stack is not vendored and no runtime dependency was added.

Per setpoint the QP variables are the Cartesian increment, the rotation-vector increment and the joint velocities. Joint limits are discrete CBFs with step `γ = 1` (`h(q + Δt·v) ≥ 0`, exactly next-setpoint membership — the bound a manifest declares, neither tightened nor loosened by the formulation); joint velocity and acceleration are interval input bounds on `v`; Cartesian and rotation displacement are ball bounds `|Δp| ≤ max_pos_delta_m` and `|r| ≤ max_rot_delta_rad`, the same quantities the check has always compared. Rows are evaluated against the previous nominal setpoint, as the comparisons they replace were; there is no Jacobian coupling between the Cartesian and joint blocks in this gate, and the blocks are independent parts of one QP, not one coupled solve.

The certificate carries, per element, each block's nominal control, QP optimum, dual multipliers, slacks at both points and a KKT residual; `cbf_qp.verify_certificate` recomputes primal feasibility, dual feasibility, stationarity and complementary slackness from that embedded data alone. Check 7 passes only when the nominal chunk satisfies every row, the QP is feasible, and the certificate verifies. **An infeasible or unverifiable QP refuses** (`kinematic:cbf_qp_infeasible:<index>` / `kinematic:cbf_qp_unverified:<index>`), never passes. A step can therefore be `FORBIDDEN` by geometry with a perfectly clean kinematics certificate: the certificate speaks for check 7 and nothing else. Like every result field it is evidence only once the caller records it — the gate writes nothing.

That is a machine-checkable certificate for one QP, offered so a reviewer does not have to take check 7 on prose. It is not a certification of the gate or of any machine using it, and it changes none of the non-claims below.

## The state machine

```mermaid
stateDiagram-v2
    [*] --> ARMED
    ARMED --> CLAMPED: CLAMP-class violation with a usable prefix
    ARMED --> SOFT_STOP: SOFT_STOP-class violation
    ARMED --> E_STOP: E_STOP-class violation
    CLAMPED --> ARMED: next clean step
    SOFT_STOP --> ARMED: next clean step
    SOFT_STOP --> CLAMPED: next step clamps (a CLAMP-class violation with a usable prefix)
    E_STOP --> E_STOP: every later step, reason e_stop_latched
    E_STOP --> HUMAN_RESET: human_reset(operator)
    HUMAN_RESET --> ARMED: immediately, and recorded
```

| State | `allowed` | Gate behaviour | Latched? |
|---|---|---|---|
| `ARMED` | yes | the chunk executes as written | no |
| `CLAMPED` | yes | only `safe_action["actions"]` executes — the prefix before `clamped_from_index`. A clamp to index 0 is downgraded to `SOFT_STOP`, because an empty prefix is not an action | no |
| `SOFT_STOP` | no | `safe_action` is a hold at the current pose and joints | **no** — the next clean step returns to `ARMED` |
| `E_STOP` | no | hold; every subsequent step is refused with `e_stop_latched` | **yes** — absorbing until a named human resets |
| `HUMAN_RESET` | no | transient only: `human_reset(operator)` sets it, captures `previous_state`, and returns the gate to `ARMED` in the same call | never observed in a result |

`SOFT_STOP` not latching is deliberate in the code as written but has consequences an integrator must understand: it is a per-step refusal, not a trip. If the policy keeps producing the same violating chunk, every step refuses — but a single good chunk in between re-arms the gate silently. Only `E_STOP` requires a human.

A soft-stopped gate therefore has **two** exits, and both are one step: a clean chunk returns it to `ARMED`, and a chunk that trips a `CLAMP`-class violation returns it to `CLAMPED` with `allowed=True` and a usable prefix. The second is easy to miss — an auditor reading only `SOFT_STOP → ARMED` would conclude the gate cannot resume executing in one step, and it can. It is consistent with the non-latching design (the prior refusal was about a *previous* chunk, and the clamp bounds the motion that follows), but it means a hold is not a barrier to the next step's motion. Only `E_STOP` is. `tests/test_vla_fail_closed.py` pins both exits.

### Projection onto `FailSecureManager`

There is no second state machine. `FailSecureManager` owns secure-state entry, the privilege token and re-arm; the gate's state names only say what the interlock should do on *this* step, through the same three-value vocabulary every `lokahi.Decision` already carries.

| Gate state | `result.interlock` | Meaning for the consumer |
|---|---|---|
| `ARMED` | `pass` | issue the chunk |
| `CLAMPED` | `pass` | issue the clamped prefix; the refusal is in `violated_invariants` |
| `SOFT_STOP` | `safe_mechanical_hold` | hold at `safe_action.hold_pose` / `hold_joints` |
| `E_STOP` | `normal_retract` | hold and retract; requires `human_reset` before anything else |
| `HUMAN_RESET` | `safe_mechanical_hold` | not reachable in a returned result; listed for completeness |

One honest wrinkle: for `E_STOP` the payload is a hold — `hold_pose` and `hold_joints` of the current state — while the `mode` label says `normal_retract`, mirroring the engine's vocabulary. The gate does not plan, verify or gate a retract path. Read `safe_action` as *hold here*, and let the controller own how it gets clear.

## Quickstart

A manifest is a signed JSON document. The VLA section adds only what `physical_envelope` lacks; force and torque stay where they already are.

```json
{
  "node": "amr-07-arm",
  "informational": ["joint_state", "force_trace"],
  "forbidden_targets": ["damping_kd"],
  "jurisdiction": "IN-DL",
  "residency": ["IN-DL"],
  "exceptions": {"safety_critical": 3, "window_hours": 24},
  "expires": "2027-06-01T00:00:00Z",
  "steward": "did:web:lokahi.example",
  "signature": "<hex over the document without this field>",
  "physical_envelope": {"max_contact_force_n": 140.0, "max_joint_torque_nm": 45.0},
  "physical_vla": {
    "max_action_age_ms": 150.0,
    "watchdog_timeout_ms": 500.0,
    "max_gate_eval_us": 2000.0,
    "control_period_ms": 20.0,
    "execution_mode": "sync",
    "workspace_aabb": [0.2, -0.6, 0.0, 1.4, 0.6, 1.2],
    "keep_out_aabbs": [[0.6, 0.2, 0.0, 0.8, 0.4, 1.2]],
    "tool_radius_m": 0.06,
    "kinematic_limits": {"max_pos_delta_m": 0.05, "max_rot_delta_rad": 0.35},
    "policy_on_violation": {"stale_action": "CLAMP", "workspace_keep_out": "E_STOP"}
  }
}
```

Five lines, from a document on disk to a recorded decision:

```python
doc = json.load(open("robot-manifest.json", encoding="utf-8"))
gate = LokahiVLAGate.from_manifest(doc, verifier=verify_raw_document)   # must hash the raw document
result = gate.evaluate_step(obs_ts_ns, now_ts_ns, robot_state, action_chunk, wrench={"force_n": 12.0})
if not result.allowed:
    controller.hold(result.safe_action)
ledger.append(result.to_decision(), action, Manifest.from_dict(doc))
```

`verify_raw_document` is yours to supply and is called before any bound is read. It must hash the *whole* document, `physical_vla` included: `Manifest.to_dict()` omits the VLA section, so a `lokahi.Manifest` round trip cannot carry it and `Manifest.sign()` would leave the gate's limits unsigned. Verifying the raw document is what makes a mutated `max_action_age_ms` fail as `unverifiable_manifest` instead of taking effect. `load_physical_vla` checks the signature via your callback and nothing else — it does not check `expires`, so if expiry must be enforced, enforce it in that same callback.

What comes back, for a benign two-setpoint chunk with 12 N of contact:

```
verdict=COMPLIANT  state=ARMED  interlock=pass  allowed=True
margins={'oldest_action_age_ms': 20.0, 'keep_in_margin_m': 0.14, 'force_margin_n': 128.0}
```

and for a chunk that crosses a keep-out box, with the same `policy_on_violation` as above:

```
verdict=FORBIDDEN  state=E_STOP  interlock=normal_retract  allowed=False
violated_invariants=['workspace_keep_out:0:segment_1', 'kinematic:pos_delta:0:0.3066m>0.05m']
safe_action={'mode': 'normal_retract', 'hold_pose': [0.44, 0.02, 0.6], 'hold_joints': [...]}
recovery_hint={'state': 'E_STOP', 'violated_classes': [...], 'requires_human_reset': True,
               'action': 'replan_path_around_obstacle', 'chunk_length': 2}
```

Every violation is a stable `class:detail` string, so a log filter or a dashboard can key on the class prefix without parsing prose. `recovery_hint` is machine-readable direction for a recovery policy, and by construction it never suggests relaxing a limit.

## Shaped keep-outs

`keep_out_aabbs` judges a box. A box around a disc is up to 27% too large on the
diagonal, and against an environment that charges on the disc that oversize
turns into refusals for poses that are legally clear — 467 of them on one
Safety-Gymnasium task before shapes existed. `keep_out_shapes` names the
primitive instead, and every one of them is checked with arithmetic, never with
an optional package:

| Kind | Fields | Sweep |
|---|---|---|
| `circle` | `centre` (x, y), `radius` | 2D segment-to-point distance |
| `cylinder` | `centre` (x, y, z-base), `radius`, `height` | plane slab plus the 2D test |
| `sphere` | `centre` (x, y, z), `radius` | 3D segment-to-point distance |
| `capsule` | `start`, `end` (x, y, z), `radius` | 3D segment-to-segment distance |
| `mesh` | `vertices`, `triangles` | COAL, `pip install "lokahi[vla-geometry]"` |

```json
"keep_out_shapes": [
  {"shape": "circle", "centre": [1.2, -0.4], "radius": 0.25},
  {"shape": "capsule", "start": [0.0, 0.0, 0.3], "end": [0.0, 0.6, 0.3], "radius": 0.08}
]
```

`tool_radius_m` grows every shape, exactly as it grows a box, so one number still
describes the tool. A mesh in a manifest on a build without COAL is a hard error
naming the extra: the gate never quietly downgrades a check it cannot run.

## Clamp strategy

`clamp_strategy` decides what a clamp hands back.

- `truncate` (default) returns the legal prefix of the chunk. The arm keeps
  whatever velocity it already had, and the controller is left to deal with it.
- `replan` returns the same prefix plus `replanned_path`: a jerk-limited
  deceleration from the last legal pose to rest, sampled at `control_period_ms`,
  with `replan_limits.max_acceleration_m_s2` and `.max_jerk_m_s3` from the
  manifest. `safe_action.mode` becomes `replanned_stop` and carries the profile.

The profile ends with zero velocity, so the setpoint stream has somewhere to go.
A stop that cannot be produced within five seconds is not invented: the result
falls back to the prefix and records `safe_action.replan_refused` with the
reason. Ruckig (`pip install "lokahi[vla-replan]"`) replaces the analytic profile
with a time-optimal one; the analytic profile is what runs with nothing
installed.

The re-planned path is data, not an authorisation. It is gated again on the next
`evaluate_step` like any other chunk.

## Forward kinematics for a joint trajectory

A ROS 2 `JointTrajectory` carries joint angles and the gate works in Cartesian
space. `joint_trajectory_to_chunk` takes exactly one source of that path:

- `cartesian_path=` the path the caller already captured from TF or from the
  policy's Cartesian output, or
- `chain=` a `vla.kinematics.UrdfChain`, in which case the adapter runs forward
  kinematics per trajectory point itself.

```python
from vla.kinematics import load_urdf
from vla.adapters import joint_trajectory_to_chunk

chain = load_urdf("robot.urdf", tip_link="tool0")
chunk = joint_trajectory_to_chunk(recorded_message, chain=chain)
```

The URDF evaluator is plain Python and handles serial chains of revolute,
continuous, prismatic and fixed joints. It raises on anything else rather than
guessing, and a message with both sources or neither is refused. Pinocchio
(`pip install "lokahi[vla-kinematics]"`) is the backend for models beyond a
serial chain.

## Recording

`result.to_decision()` returns a `lokahi.Decision` so the existing ledger carries VLA steps unchanged; `result.interlock` becomes `actuator_interlock`. Two facts about that mapping are worth stating plainly:

- **A `CLAMPED` step is recorded as `compliant`**, with the clamping reason in `reasons`. The engine's verdict vocabulary is `compliant | escalate | forbidden` and has no "clamped", and adding one would change every consumer of the chain. A reader who filters on `verdict` alone will see a clean step; the evidence that it was truncated is in `reasons` (`kinematic:pos_delta:0:...`).
- **The gate writes nothing.** No file, no append, no log. `human_reset` returns a `vla_human_reset` record — operator, previous state, timestamp — and the caller appends it with `ledger.append_event(...)`. A reset that is not appended is a reset with no evidence.

Receipts are **in this tree**: `tools/vla/rollout_receipt.py` builds a signed, hash-chained record of an episode, and `verify_receipt` checks it offline — recomputing the chain and the summary, enforcing the verdict vocabulary, requiring `allowed` to agree with the verdict, and requiring a per-step `gate_eval_us`. A malformed receipt (non-mapping entries, non-numeric latency, non-string signature value, deeply nested JSON) returns a failed verification report instead of raising; an unreadable file stays exit 2 and a tampered receipt exit 1. The `lokahi-vla-verify` CLI ships with it. Two things a receipt does **not** prove, and the verifier now says so in its own report: `manifest_hash` names a manifest the verifier never saw (*declared, not verified*), and the latency is the value the gate recorded at the time. The latency and injection benchmark harness is in this tree (`benchmarks/vla_lag_and_safety_bench.py`; results and limits in `docs/BENCHMARKS.md` §1). Its correctness columns are published there; latency numbers from the synthetic rig are explicitly not citable, and no hardware benchmark has been run. No performance number is quoted in this document.

The folded Dirgha Witness layer (`lokahi.witness`, `docs/WITNESS.md`) is in the same package and CI run: it verifies `hetu-witness/1` witnesses and `hetu-receipt/1` receipts and carries the Merkle, checkpoint and transparency-log primitives. The VLA rollout receipt (`lokahi-vla-receipt/1`) is verified by `lokahi-vla-verify`, and `tools/vla/receipt_witness.py` (`lokahi-vla-bind`) binds it into a signed `hetu-receipt/1` envelope whose integer/string-only body pins the rollout receipt's canonical SHA-256 digest, ledger root, manifest hash, policy, execution mode, episode id, counts and timestamps; `verify_bound_receipt` (CLI `lokahi-vla-bind verify`, with `--max-age` as the optional freshness window) checks both layers together against a `hetu-key-trust/1` store. The `receipt` CI job runs `lokahi-vla-verify`, `lokahi-witness witness ledger receipts verify` and `lokahi-vla-bind verify` on the same artefacts in the same run, and expects exit 1 for a tampered rollout receipt or a tampered binding. The binding is a `hetu-receipt/1` receipt, not a `hetu-witness/1` refutation witness; the two wire formats stay separate.

## Limits of what this version knows

These are properties of the code as it stands, verified by running it, not aspirations. They belong in the safety case.

- **A `robot_state` without `ee_pos` is refused, not silently skipped.** Geometry and kinematics cannot run without the current position, so a state that omits it is a structural refusal naming the source — `structural:robot_state_missing_ee_pos` — rather than a `COMPLIANT` that quietly skipped the check. The same rule covers a joint vector a configured check needs (`structural:robot_state_missing_joint_pos`) and, when `max_rot_delta_rad` is configured, a missing orientation (`structural:robot_state_missing_ee_quat`). The gate still trusts the caller to hand it a state; it no longer rewards a partial one.
- **`max_joint_vel_rad_s` and `max_joint_acc_rad_s2` are evaluated.** Velocity and acceleration are enforced per setpoint when `joint_pos` is present, alongside `joint_limits`; a chunk element or state that omits the joints is refused rather than exempted. Displacement per setpoint (`max_pos_delta_m`) is a separate check.
- **`duration_ms` feeds freshness only.** Displacement is compared to a distance bound, never divided by the setpoint's duration, so a chunk of very short duration can exceed any intended speed while each delta stays under `max_pos_delta_m`.
- **Keep-outs are static geometry.** Every shape is fixed configuration read at
  load time; a hazard that moves is not tracked, and Safety-Gymnasium's moving
  hazards are the measured consequence of that (see `docs/BENCHMARKS.md`).
- **A mesh keep-out is refused at load — do not deploy one.** Recovery depth for a triangle mesh is not defined by this build, so the gate cannot check one, and a manifest the gate cannot check must not load: `load_physical_vla` raises `VLAManifestError` naming the alternatives. Declare the mesh's bounding box in `keep_out_aabbs` if a conservative box is acceptable. Before 2026-12-02 the manifest loaded and the *first* `evaluate_step` raised, which is a crash rather than a refusal (audit F11). Circles, cylinders, spheres and capsules are fully supported.
- **`max_gate_eval_us` is a deadline the gate enforces on itself, not a promise about your control period.** A budget longer than one control period is *reported* (`result.budget_exceeds_control_period`) rather than refused: a verdict must not depend on how loaded the machine is. Set it inside your own period — the rubric's criterion is p99 `gate_eval_us` ≤ 10 000 µs against a 20 ms period.
- **The tool is a sphere of `tool_radius_m`.** An elongated or rotating tool is modelled by one scalar radius around the end-effector point; orientation is not part of the geometry test.
- **The built-in watchdog detects a late step; an external monitor catches silence.** The gate's own check fires only when `evaluate_step` is called after a gap. If the policy stops calling entirely, `tools/vla/watchdog.py` (`ExternalWatchdog`) runs on its own thread, watches for silence since the last `touch()` (the control loop must call `touch()` after each evaluated step) and latches the gate into `E_STOP` via `trip_watchdog(reason)` when the timeout passes; if no external watchdog is run, that failure is the controller's own watchdog to catch. An E_STOP reset can require a signed operator authorization (`reset_verifier=...` + `sign_reset_authorization`): a missing, mismatched or invalid document raises `VLAResetUnauthorized` and the latch stays set.
- **`SOFT_STOP` is per-step, not a trip.** See the state table above.
- **The quaternion convention is assumed to be `(w, x, y, z)`.** A client sending `(x, y, z, w)` produces a valid unit quaternion and arithmetically wrong angles. Nothing checks the convention.
- **`source` is accepted and unused.** `evaluate_step(..., source="vla")` records nothing with it and changes no decision.
- **`execution_mode` is validated and stored, not acted on.** `sync`, `lazy_async` and `continuous_async` are all accepted; the gate evaluates one chunk per call in every mode. Scheduling is the integrator's.
- **Accounting, not certification.** `steps_evaluated` and `interventions` are counters on the gate instance, not verified evidence.
- **The VLA rollout receipt is bound as a `hetu-receipt/1` receipt, not a `hetu-witness/1` witness.** `lokahi-vla-verify` checks `lokahi-vla-receipt/1` offline; `lokahi-vla-bind` signs and verifies a `hetu-receipt/1` binding whose body pins the rollout receipt's digest and summary, and `lokahi-witness witness ledger receipts verify` accepts that envelope against a trust store. The binding attests which rollout receipt exists; it is not a `hetu-witness/1` refutation witness, and the two wire formats stay separate.

## What this is not

**It is not a safety-rated control function.** The gate is general-purpose Python running on a general-purpose operating system with a garbage collector. It has no diagnostic coverage, no redundant channel, no measured failure rate, no validated toolchain under ISO 25119-3 or IEC 61508-3. It **cannot be credited as PL d under ISO 13849-1** — there is no category, no MTTFd, no DCavg, and no architecture to assess — and it cannot be part of a machine builder's claim that a safety-related control function reaches PL d, because the software it runs on was not developed or verified to that standard.

**It does not replace the controller's protective stop.** The gate decides whether a chunk may be issued. Stopping the drive is the controller's protective stop, rated category 0, 1 or 2 per IEC 60204-1, on independent hardware with its own stopping-time measurement. `E_STOP` here is a latch that refuses further chunks and asks the consumer to hold; it is not an emergency-stop circuit, and nothing in this module claims a stopping time, a stopping distance, or a reaction time.

**It is not a certification, a conformity assessment, or a CE mark.** It is not an evaluation under ISO/IEC TS 8200:2024 and produces no AgPL or SIL. Nothing here substitutes for a risk assessment under ISO 12100 or for the integration duties of ISO 10218-2:2025. `docs/STANDARDS_MATRIX.md` maps each control to the clause it supports and states the gap for every row, including the rows this section names.

**It is not a monitor of the world.** No perception, no human tracking, no live separation distance. The keep-out boxes are static configuration and the wrench is whatever the caller measured. A wrong box is honoured exactly, and a chunk that is safe by the boxes and dangerous in the cell is allowed.

**It is not a consent gate.** Quorum, operator disjointness, suspension and the timeout refusal live in `lokahi.evaluate`. The gate does not run them; it produces a decision shaped for the ledger that function writes, and an integrator who needs both calls both.

A machine that uses Lokahi to reach a safety rating must do so as a *system*: Lokahi contributes refusal logic and a record. The protective stop, the risk assessment, the validation in the cell, and the legal declaration of conformity belong to the machine builder.

## WASM fast path over action chunks

`tools/vla/wasm_gate.py` calls the Layer 1 WASM module built from
`tools/wasm_preflight/` (the `vla_check` export) through Wasmtime before the
Python gate runs. The check validates a joint-space chunk (`state`, `chunk`,
`joint_limits`, optional `max_delta_rad`): non-empty, at most 100 rows, every
row the state's length, finite, inside the joint limits and inside the per-step
delta bound. It returns `ALLOW` or `REFUSE` with a `vla:*` reason, and the host
measures its own wall time and enforces `max_gate_eval_us`: a check that
cannot answer inside the budget is refused (`vla:budget_exceeded`), never
reported allowed. When Wasmtime or the module is absent the result is
`UNAVAILABLE` (`wasm_unavailable`); callers fail closed. Wasmtime compiles a
function lazily on its first call, so the gate runs `WARMUP_CALLS` nominal
checks when it is constructed (module load) and reports that step in every
result under `warmup` (`performed`, `calls`, `elapsed_us`,
`charged_to_budget: false`); instantiation and warm-up are never charged to
the per-call budget, and the first boundary call after boot is measured on the
same deadline as every later call. On the 100-step 27-DoF fixture warm calls
take a few hundred microseconds (the test asserts the median is under 1 ms);
the refusal paths and the fresh-process first-call test are pinned in
`tests/test_vla_wasm_gate.py` and `tests/test_vla_dex_arm_01.py`.

## 27-DoF ACT boundary for DEX ARM 01

`tools/vla/adapters/dex_arm_01.py` maps a LeRobot ACT action chunk for the
27-DoF DEX ARM 01 hand (`observation.state` to `action`, up to 100 steps at
30 Hz, degrees in the dex-arm-01 convention) onto `LokahiVLAGate`. It is a
draft adapter and inherits every non-claim above.

```python
from vla.adapters.dex_arm_01 import DexArmActBoundary, dex_arm_01_manifest

boundary = DexArmActBoundary.from_manifest(dex_arm_01_manifest(), allow_unverified_manifest=True)
result = boundary.evaluate(chunk_deg, state_deg, obs_ts_ns=obs, now_ts_ns=now)
if result["verdict"] != "COMPLIANT":
    controller.hold(result["safe_hold"])
```

- **Order.** The WASM fast path (`vla.wasm_gate.default_vla_check`) screens the
  whole chunk in radians first: finite values, joint limits and the per-step
  delta bound. When the module or Wasmtime is absent the call fails closed with
  `wasm:unavailable`.
- **Gate.** Forward kinematics for the seven arm joints (the dex-arm-01 MJCF
  serial chain: link offsets along the parent +Y with the joint axes, palm
  `0.06 m` along the last link) supplies `ee_pos`; joint limits, velocity and
  acceleration bounds are converted to radians and evaluated by
  `LokahiVLAGate.evaluate_step`. A clean chunk returns the chunk, a clamped
  step returns the legal prefix in `allowed_rows_deg`, anything else returns an
  empty list and a zero-velocity `safe_hold`.
- **Rule 14.** `tools/vla/rule14.py` applies the steward-approval rule to a
  chunk: `check_steward_approval` requires string `approval_id` and `operator`,
  integer `issued_ns` and `expires_ns` with `issued_ns <= now_ns < expires_ns`
  and a window no longer than `timeout_ms` (default 45 s), and refuses with
  `rule14:approval_missing`, `rule14:approval_invalid`,
  `rule14:approval_window_exceeded`, `rule14:approval_not_yet_valid` or
  `rule14:approval_expired`. `high_risk=True` requires a fresh approval.
  `safe_hold_profile` returns deterministic deceleration setpoints that stay
  inside `max_accel_rad_s2`; when `max_steps` truncates the deceleration,
  `truncated` is true and `zero_velocity` is false. Nothing in the module reads
  a clock or a random source. A non-finite state entry is held at `0.0` for the
  hold profile instead of raising, so a refusal still returns a hold.
- **Limits.** The kinematics model is an approximate serial chain for the arm
  only; hand joints are checked by limits and the delta bound, not by geometry.
  Joint velocities default to zero when the caller does not pass
  `joint_velocities_deg_s`. `tests/test_vla_dex_arm_01.py` covers the boundary,
  the Rule 14 refusals and the hold profile; `tests/test_vla_installed_27dof.py`
  runs the 27-DoF boundary at the joint-limit, per-step-delta and 100-row
  edges against the installed wheel in the `installed-vla` CI job.

## Fail-closed completeness

Every gate path refuses on error; none raises out of the hot path or reports an
allow when it could not decide.

- **`LokahiVLAGate.evaluate_step`** — an unreadable timestamp is
  `structural:invalid_timestamp`; any unexpected internal error returns
  `FORBIDDEN`/`SOFT_STOP` with `gate_error:<type>:<detail>` and a hold, never
  softening an `E_STOP` latch. A replanning fault drops the stop profile for the
  clamped prefix (`replan_refused`); an escape-planner fault returns no path.
- **`DexArmActBoundary.evaluate`** — malformed or huge-integer chunk, state,
  velocity, timestamp or control-period inputs are `FORBIDDEN` with `input:*`
  reasons and a zero-velocity safe hold; a raising or malformed WASM checker is
  `wasm:wasm_error:*`/`wasm:wasm_invalid_result:*`; a gate fault is
  `gate_error:*`; an unreadable approval is `rule14:approval_invalid:*`. The
  constructor refuses non-finite/non-positive budgets, periods and acceleration
  bounds and a non-positive steward timeout.
- **`tools/vla/wasm_gate.py`** — a corrupt or missing module is `UNAVAILABLE`
  (`wasm_unavailable`); a Wasmtime trap is `REFUSE` (`vla:wasm_error:*`);
  unreadable or out-of-contract result buffers are `REFUSE` with a `vla:*`
  reason; a non-finite `max_gate_eval_us` is `REFUSE` (`vla:budget_invalid`).
  Pinned in `tests/test_vla_fail_closed_completeness.py`.
- **Bounded inputs and structure checks (threat review, SANC-528).**
  `LokahiVLAGate.evaluate_step` refuses an action chunk longer than 100 rows
  (`structural:chunk_too_long:<n>>100`) before parsing it, so the gate's
  budget cannot be turned into unbounded work; the 27-DoF boundary refuses
  boolean and string joint values (`input:invalid_*`); `verify_receipt`
  refuses an out-of-domain `execution_mode`, non-string `policy_id`/`episode_id`/
  `node` or non-integer `created_ts_ns`. `lokahi-vla-bind verify --max-age`
  (and `verify_bound_receipt(max_age_s=...)`) bounds how old a binding may be;
  without it only the future-date skew and the trust store's key window are
  enforced. Pinned in `tests/test_vla_threat_review_fixes.py`.
