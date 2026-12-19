//! Local policy inspection, intentionally independent of VM state and runtime.

use crate::agent_policy::LoadedPolicy;
use crate::cli::PolicyAction;
use anyhow::{Result, bail};
use serde::Serialize;
use std::path::Path;

#[derive(Serialize)]
struct Validation {
    schema_version: u8,
    valid: bool,
    enforceable: bool,
    http_rules: usize,
    unsupported_network_rules: usize,
    declared_only_rules: usize,
    reason: &'static str,
}

fn read_policy(path: &Path) -> Result<LoadedPolicy> {
    // Existing loader diagnostics can quote invalid values from the source file.
    // Do not emit those values in inspection output (including on a bad file).
    LoadedPolicy::load(path)
        .map_err(|_| anyhow::anyhow!("cannot read a valid version 1 JSON policy"))
}

/// Inspect a policy without opening state, selecting an adapter or contacting the host.
pub fn inspect(action: PolicyAction) -> Result<i32> {
    match action {
        PolicyAction::Validate { file, json } => {
            let policy = match read_policy(&file) {
                Ok(policy) => policy,
                Err(_) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string(&Validation {
                                schema_version: 1,
                                valid: false,
                                enforceable: false,
                                http_rules: 0,
                                unsupported_network_rules: 0,
                                declared_only_rules: 0,
                                reason: "invalid_or_unreadable_policy",
                            })?
                        );
                        return Ok(1);
                    }
                    bail!("cannot read a valid version 1 JSON policy");
                }
            };
            let count = |action| {
                policy
                    .policy
                    .rules
                    .iter()
                    .filter(|rule| rule.action == action)
                    .count()
            };
            let enforceable = policy.require_runnable().is_ok();
            let report = Validation {
                schema_version: 1,
                valid: true,
                enforceable,
                http_rules: count("http"),
                unsupported_network_rules: count("network"),
                declared_only_rules: policy.declared_only_count(),
                reason: if enforceable {
                    "http_rules_supported"
                } else {
                    "contains_non_executable_rules"
                },
            };
            if json {
                println!("{}", serde_json::to_string(&report)?);
            } else if enforceable {
                println!(
                    "valid and accepted by the HTTP policy evaluator ({} HTTP rules); runtime enforcement not tested",
                    report.http_rules
                );
            } else {
                println!(
                    "valid policy, not enforceable: {} unsupported network rules, {} declared-only rules",
                    report.unsupported_network_rules, report.declared_only_rules
                );
            }
            Ok(i32::from(!enforceable))
        }
        PolicyAction::Explain {
            file,
            host,
            method,
            path,
            json,
        } => {
            let policy = read_policy(&file)?;
            let result = policy.explain_http(&host, &method, &path)?;
            if json {
                println!("{}", serde_json::to_string(&result)?);
            } else if let (Some(index), Some(specificity)) = (result.rule_index, result.specificity)
            {
                println!(
                    "{}: rule at index {} (zero-based; {} constraints, {}-byte path prefix)",
                    result.decision,
                    index,
                    specificity.constrained_fields,
                    specificity.path_prefix_bytes
                );
            } else {
                println!("deny: no matching HTTP rule; default deny");
            }
            Ok(0)
        }
        PolicyAction::Allow { .. } | PolicyAction::Revoke { .. } => {
            bail!("grant modification requires a VM context")
        }
    }
}
