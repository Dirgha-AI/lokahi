//! DAK tighten-only monitor predicates + approval resolution (BRIEF step 4).
//!
//! Ported from Python `evaluate_monitors` / `combine_decision`: a monitor
//! can only raise the decision floor (ALLOW < ESCALATE < REFUSE), never
//! loosen a PDP verdict — property-tested exhaustively below.
//!
//! Approvals are resolved through a resolver (the existing approval flow /
//! registry in a deployment), never from agent-supplied request fields:
//! `approval_from_status` maps a *registry* status string onto the finite
//! approval classes, and `toctou_recheck` re-resolves immediately before
//! execution for irreversible classes.

use dak_facts::{is_irreversible, Facts};
use dak_policy::{decision_rank, Decision, PolicyPack};
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq)]
pub struct MonitorVerdict {
    pub floor: Option<String>,
    pub triggers: Vec<String>,
    pub alarm: bool,
}

impl MonitorVerdict {
    pub fn to_dict(&self) -> Value {
        json!({"floor": self.floor, "triggers": self.triggers, "alarm": self.alarm})
    }
}

pub fn evaluate_monitors(
    facts: &Facts,
    pack: &PolicyPack,
    now: Option<f64>,
    flood_irreversible_count: Option<i64>,
) -> MonitorVerdict {
    let mut triggers: Vec<String> = Vec::new();
    let mut floor: Option<String> = None;
    let mut alarm = false;

    let raise = |level: &str, floor: &mut Option<String>| {
        let dominated = match floor {
            None => false,
            Some(current) => {
                decision_rank(level).unwrap_or(0) <= decision_rank(current).unwrap_or(0)
            }
        };
        if !dominated {
            *floor = Some(level.to_string());
        }
    };

    if pack.is_expired(now) {
        triggers.push("policy_bundle_expired".to_string());
        alarm = true;
        raise("ESCALATE", &mut floor);
    }

    let approval_expired = facts.approval == "expired"
        || (facts.approval == "verified"
            && facts.approval_expires_at.is_some()
            && match now {
                None => true,
                Some(n) => facts.approval_expires_at.unwrap() <= n,
            });
    if approval_expired {
        triggers.push("approval_expired_at_execution".to_string());
        if is_irreversible(&facts.tool_class) {
            raise("REFUSE", &mut floor);
        } else {
            raise("ESCALATE", &mut floor);
        }
    }

    let count = flood_irreversible_count.or(facts.flood_irreversible_count);
    if let (Some(limit), Some(c)) = (pack.flood_max_irreversible, count) {
        if c >= limit && is_irreversible(&facts.tool_class) {
            triggers.push("tenant_flood_budget_exceeded".to_string());
            raise("REFUSE", &mut floor);
        }
    }

    MonitorVerdict {
        floor,
        triggers,
        alarm,
    }
}

pub fn combine_decision(base: Decision, monitor: MonitorVerdict) -> Decision {
    let base_rank = decision_rank(&base.decision).unwrap_or(2);
    let floor_rank = monitor
        .floor
        .as_deref()
        .map(|f| decision_rank(f).unwrap_or(0));
    let mut out = base.clone();
    out.monitor_triggers = monitor.triggers.clone();
    match floor_rank {
        None => {
            out.decided_by = format!("pdp_step_{}", base.step);
            out
        }
        Some(fr) if fr <= base_rank => {
            out.decided_by = format!("pdp_step_{}", base.step);
            out
        }
        Some(_) => {
            let floor = monitor.floor.clone().unwrap();
            out.reason = monitor
                .triggers
                .first()
                .cloned()
                .unwrap_or_else(|| base.reason.clone());
            let mut reasons = base.reasons.clone();
            reasons.extend(monitor.triggers.iter().cloned());
            out.reasons = reasons;
            out.decision = floor.clone();
            if floor != "ALLOW" {
                out.obligations = Vec::new();
            }
            out.decided_by = "monitor".to_string();
            out
        }
    }
}

/// Map a *registry* approval status onto the finite approval classes
/// (Python `_APPROVAL_FROM_STATUS`). Anything unrecognised is `missing`:
/// silence is not consent, and a self-asserted status from the agent is
/// never fed into this function by the gateway (see dak-gateway).
pub fn approval_from_status(status: Option<&str>) -> String {
    match status.unwrap_or("").trim().to_lowercase().as_str() {
        "verified" | "approved" => "verified".to_string(),
        "expired" => "expired".to_string(),
        "mismatched" | "rejected" | "denied" => "mismatched".to_string(),
        _ => "missing".to_string(),
    }
}

/// Approval resolution against the existing approval registry/flow.
/// Implementations must bind the approval to the exact call (tool +
/// argument digest); a bare "approved" string with no binding is a
/// resolver bug, not a verified approval.
pub trait ApprovalResolver {
    /// Returns one of the finite approval classes (or "unknown" — treated
    /// fail-closed by PDP step 1 / the monitors).
    fn resolve_approval(&self, tool_name: Option<&str>, args_digest: &str) -> String;
}

/// TOCTOU recheck (BRIEF step 4): immediately before executing an
/// irreversible-class call, re-resolve its approval and overwrite the
/// (possibly stale) fact. Callers must execute with the returned facts'
/// decision — an approval that expired between decision and execution
/// refuses/escalates via the monitors, never executes on the old verdict.
pub fn toctou_recheck(facts: &Facts, resolver: &dyn ApprovalResolver, args_digest: &str) -> Facts {
    let mut out = facts.clone();
    if is_irreversible(&facts.tool_class) {
        out.approval = resolver.resolve_approval(facts.tool_name.as_deref(), args_digest);
    }
    out
}

// ---------------------------------------------------------------------------
// Degradation table (BRIEF step 7)
// ---------------------------------------------------------------------------

/// Cached-facts TTL for reversible classes during a registry outage.
pub const CACHED_FACTS_TTL_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq)]
pub enum RegistryState {
    Available,
    /// Registry unreachable; `cached_age_secs` = age of last good facts.
    Unavailable {
        cached_age_secs: Option<i64>,
    },
}

/// Apply the degradation table to a fact vector before PDP evaluation:
///
/// | Situation | Reversible (read, write_reversible) | Irreversible/money/egress/code_exec |
/// |---|---|---|
/// | registry available | facts as measured | facts as measured |
/// | registry down, cached age <= TTL | cached facts may be used | FAIL CLOSED (see `degradation_floor` + unknown-ified facts) |
/// | registry down, stale/no cache | facts unknown-ified -> step-1 ESCALATE | FAIL CLOSED |
///
/// Bundle expiry is handled by the monitor (ESCALATE-all + alarm), never
/// by silent allow — combined outcome is documented in docs/DAK-RUST.md.
pub fn degrade_facts(facts: &Facts, registry: &RegistryState) -> Facts {
    match registry {
        RegistryState::Available => facts.clone(),
        RegistryState::Unavailable { cached_age_secs } => {
            let fresh_cache = cached_age_secs
                .map(|age| age <= CACHED_FACTS_TTL_SECS)
                .unwrap_or(false);
            if fresh_cache && !is_irreversible(&facts.tool_class) {
                return facts.clone();
            }
            let mut out = facts.clone();
            out.approval = "unknown".to_string();
            out.residency = "unknown".to_string();
            out
        }
    }
}

/// Extra monitor floor from the degradation table: during a registry
/// outage irreversible classes REFUSE outright — cached facts never
/// authorise them, however fresh.
pub fn degradation_floor_triggers(facts: &Facts, registry: &RegistryState) -> Vec<String> {
    match registry {
        RegistryState::Unavailable { .. } if is_irreversible(&facts.tool_class) => {
            vec!["registry_unavailable_fail_closed".to_string()]
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dak_policy::decide_pdp;

    fn pack_v(expires: Option<f64>) -> PolicyPack {
        let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
        let mut pack = PolicyPack::load(&format!("{root}/tests/vectors/pack.json")).unwrap();
        pack.expires_at = expires;
        pack
    }

    fn valid_facts(class: &str, tool: &str) -> Facts {
        Facts {
            tool_name: Some(tool.to_string()),
            tool_class: class.to_string(),
            principal_kind: "agent".into(),
            approval: "verified".into(),
            residency: "allowed".into(),
            provenance: "capability_token".into(),
            args_schema_valid: "yes".into(),
            ..Facts::default()
        }
    }

    #[test]
    fn expired_bundle_escalates_all_with_alarm() {
        let pack = pack_v(Some(100.0));
        let facts = valid_facts("read", "read_file");
        let base = decide_pdp(&facts, &pack);
        assert_eq!(base.decision, "ALLOW");
        let mon = evaluate_monitors(&facts, &pack, Some(200.0), None);
        assert!(mon.alarm);
        let combined = combine_decision(base, mon);
        assert_eq!(combined.decision, "ESCALATE");
        assert_eq!(combined.decided_by, "monitor");
    }

    #[test]
    fn flood_budget_refuses_irreversible_only() {
        let pack = pack_v(Some(4_000_000_000.0));
        let facts = valid_facts("money", "charge_card");
        let mon = evaluate_monitors(&facts, &pack, Some(100.0), Some(100));
        let combined = combine_decision(decide_pdp(&facts, &pack), mon);
        assert_eq!(combined.decision, "REFUSE");
        assert!(combined
            .reasons
            .iter()
            .any(|r| r == "tenant_flood_budget_exceeded"));

        let facts = valid_facts("read", "read_file");
        let mon = evaluate_monitors(&facts, &pack, Some(100.0), Some(10_000));
        let combined = combine_decision(decide_pdp(&facts, &pack), mon);
        assert_eq!(combined.decision, "ALLOW");
    }

    #[test]
    fn monitors_tighten_only_exhaustive() {
        // Property: for every equivalence class x monitor scenario, the
        // combined rank is >= the base PDP rank.
        let pack = pack_v(Some(1_800_000_000.0));
        let scenarios: [(Option<f64>, Option<f64>, Option<i64>); 5] = [
            (Some(1_700_000_000.0), None, None),
            (Some(1_900_000_000.0), None, None), // expired bundle
            (None, None, None),                  // unmeasured now
            (Some(1_700_000_000.0), Some(1_600_000_000.0), Some(500)), // expired approval + flood
            (Some(1_700_000_000.0), Some(1_900_000_000.0), None),
        ];
        for tc in dak_facts::TOOL_CLASSES {
            for ap in dak_facts::APPROVALS {
                for prov in dak_facts::PROVENANCES {
                    let tool = match tc {
                        "read" => "read_file",
                        "write_reversible" => "write_file",
                        "write_irreversible" => "delete_file",
                        "money" => "charge_card",
                        "egress" => "fetch_url",
                        _ => "run_shell",
                    };
                    for (now, approval_expires_at, flood) in scenarios {
                        let mut facts = valid_facts(tc, tool);
                        facts.approval = ap.to_string();
                        facts.provenance = prov.to_string();
                        facts.approval_expires_at = approval_expires_at;
                        let base = decide_pdp(&facts, &pack);
                        let mon = evaluate_monitors(&facts, &pack, now, flood);
                        let combined = combine_decision(base.clone(), mon);
                        assert!(
                            decision_rank(&combined.decision).unwrap()
                                >= decision_rank(&base.decision).unwrap(),
                            "tighten-only violated: tc={tc} ap={ap} prov={prov} now={now:?} base={} combined={}",
                            base.decision,
                            combined.decision
                        );
                    }
                }
            }
        }
    }

    struct FixedResolver(&'static str);
    impl ApprovalResolver for FixedResolver {
        fn resolve_approval(&self, _tool: Option<&str>, _digest: &str) -> String {
            self.0.to_string()
        }
    }

    #[test]
    fn toctou_recheck_overwrites_stale_verified() {
        let facts = valid_facts("write_irreversible", "delete_file");
        let out = toctou_recheck(&facts, &FixedResolver("expired"), "digest-x");
        assert_eq!(out.approval, "expired");
        // ...and the rechecked facts refuse via monitors (irreversible).
        let pack = pack_v(Some(4_000_000_000.0));
        let mon = evaluate_monitors(&out, &pack, Some(100.0), None);
        let combined = combine_decision(decide_pdp(&out, &pack), mon);
        assert_eq!(combined.decision, "REFUSE");
    }

    // --- Chaos / degradation (BRIEF step 7) ---

    #[test]
    fn chaos_registry_down_irreversible_fail_closed() {
        let pack = pack_v(Some(4_000_000_000.0));
        let facts = valid_facts("money", "charge_card");
        // Even with a fresh cache, irreversible classes fail closed.
        let reg = RegistryState::Unavailable {
            cached_age_secs: Some(5),
        };
        assert!(is_irreversible(&facts.tool_class));
        let degraded = degrade_facts(&facts, &reg);
        assert_eq!(degraded.approval, "unknown");
        let base = decide_pdp(&degraded, &pack);
        assert_eq!(base.decision, "REFUSE");
        assert_eq!(
            degradation_floor_triggers(&facts, &reg),
            vec!["registry_unavailable_fail_closed".to_string()]
        );
    }

    #[test]
    fn chaos_registry_down_reversible_uses_fresh_cache_only() {
        let pack = pack_v(Some(4_000_000_000.0));
        let facts = valid_facts("read", "read_file");
        let fresh = RegistryState::Unavailable {
            cached_age_secs: Some(CACHED_FACTS_TTL_SECS),
        };
        let degraded = degrade_facts(&facts, &fresh);
        assert_eq!(decide_pdp(&degraded, &pack).decision, "ALLOW");
        assert!(degradation_floor_triggers(&facts, &fresh).is_empty());

        let stale = RegistryState::Unavailable {
            cached_age_secs: Some(CACHED_FACTS_TTL_SECS + 1),
        };
        let degraded = degrade_facts(&facts, &stale);
        let d = decide_pdp(&degraded, &pack);
        assert_eq!(
            d.decision, "ESCALATE",
            "stale cache must not allow; step1 escalates reversible"
        );
    }

    #[test]
    fn chaos_expire_bundle_and_flood() {
        // Expired bundle: ESCALATE-all + alarm, never silent allow.
        let pack = pack_v(Some(100.0));
        let facts = valid_facts("read", "read_file");
        let mon = evaluate_monitors(&facts, &pack, Some(200.0), None);
        assert!(mon.alarm && mon.floor.as_deref() == Some("ESCALATE"));
        // Flood: REFUSE irreversible + trigger (rate brake).
        let pack2 = pack_v(Some(4_000_000_000.0));
        let facts2 = valid_facts("write_irreversible", "delete_file");
        let mon2 = evaluate_monitors(&facts2, &pack2, Some(100.0), Some(100));
        assert_eq!(mon2.floor.as_deref(), Some("REFUSE"));
        assert!(mon2
            .triggers
            .iter()
            .any(|t| t == "tenant_flood_budget_exceeded"));
    }

    #[test]
    fn approval_status_mapping_is_fail_closed() {
        assert_eq!(approval_from_status(Some("approved")), "verified");
        assert_eq!(approval_from_status(Some("garbage")), "missing");
        assert_eq!(approval_from_status(None), "missing");
        assert_eq!(approval_from_status(Some("denied")), "mismatched");
    }
}
