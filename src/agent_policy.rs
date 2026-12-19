//! Host-side action policy for the first agent sandbox enforcement slice.
//!
//! HTTP and network rules are usable by host enforcement. File, command, and
//! MCP rules are parsed for forward compatibility but remain declared-only.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPolicy {
    pub schema_version: u32,
    pub default: String,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub action: String,
    pub decision: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    pub policy: AgentPolicy,
    pub hash: String,
    pub path: String,
}

impl LoadedPolicy {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("cannot read policy file {}", path.display()))?;
        let policy: AgentPolicy =
            serde_json::from_slice(&bytes).context("invalid agent policy JSON")?;
        policy.validate()?;
        let canonical = serde_json::to_vec(&policy)?;
        let hash = format!("sha256:{:x}", Sha256::digest(canonical));
        Ok(Self {
            policy,
            hash,
            path: path.to_string_lossy().into_owned(),
        })
    }

    pub fn declared_only_count(&self) -> usize {
        self.policy
            .rules
            .iter()
            .filter(|rule| !matches!(rule.action.as_str(), "http" | "network"))
            .count()
    }

    pub fn require_runnable(&self) -> Result<()> {
        if self
            .policy
            .rules
            .iter()
            .any(|rule| rule.action == "network")
        {
            bail!("network policy rules are not wired yet; use host policy grants or http rules");
        }
        if self.declared_only_count() != 0 {
            bail!(
                "policy contains declared-only rules: guest-side file/command/MCP enforcement is not implemented yet; only http rules are accepted"
            );
        }
        Ok(())
    }

    pub fn allows_http(&self, host: &str, method: &str, path: &str) -> bool {
        self.http_match(host, method, path)
            .is_some_and(|rule| rule.allow)
    }

    /// Validate a hypothetical request and explain its HTTP-only policy decision.
    pub fn explain_http(&self, host: &str, method: &str, path: &str) -> Result<HttpDecision> {
        self.require_runnable()?;
        canonical_host(host)?;
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-') {
            bail!("HTTP method must be uppercase");
        }
        if !path.starts_with('/')
            || path.contains(['?', '#'])
            || path.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("HTTP request path must start with '/' and omit whitespace, query and fragment");
        }
        Ok(match self.http_match(host, method, path) {
            Some(rule) => HttpDecision {
                decision: if rule.allow { "allow" } else { "deny" },
                reason: "matching_rule",
                rule_index: Some(rule.index),
                specificity: Some(rule.specificity),
            },
            None => HttpDecision {
                decision: "deny",
                reason: "default_no_match",
                rule_index: None,
                specificity: None,
            },
        })
    }

    fn http_match(&self, host: &str, method: &str, path: &str) -> Option<HttpMatch> {
        let mut best: Option<HttpMatch> = None;
        for (index, rule) in self.policy.rules.iter().enumerate() {
            if rule.action != "http"
                || !rule.host.as_deref().is_some_and(|h| host_matches(h, host))
                || rule.method.as_deref().is_some_and(|m| m != method)
                || rule
                    .path_prefix
                    .as_deref()
                    .is_some_and(|p| !path_prefix_matches(p, path))
            {
                continue;
            }
            let specificity = HttpSpecificity {
                constrained_fields: usize::from(rule.method.is_some())
                    + usize::from(rule.path_prefix.is_some()),
                path_prefix_bytes: rule.path_prefix.as_deref().map_or(0, str::len),
            };
            let allow = rule.decision == "allow";
            if best.as_ref().is_none_or(|current| {
                specificity > current.specificity
                    || (specificity == current.specificity && current.allow)
            }) {
                // At equal specificity, deny wins; among allows, last match wins.
                // Keep the first equally specific deny as the decisive rule.
                best = Some(HttpMatch {
                    index,
                    allow,
                    specificity,
                });
            }
        }
        best
    }
}

/// Ordering used for equally eligible HTTP rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct HttpSpecificity {
    /// Count of method and path restrictions present on this rule.
    pub constrained_fields: usize,
    /// Length of the configured path prefix in bytes.
    pub path_prefix_bytes: usize,
}

struct HttpMatch {
    index: usize,
    allow: bool,
    specificity: HttpSpecificity,
}

/// One simulated policy outcome, without echoing request or rule values.
#[derive(Debug, Serialize)]
pub struct HttpDecision {
    /// Either allow or deny.
    pub decision: &'static str,
    /// Whether a rule decided the outcome or the default applied.
    pub reason: &'static str,
    /// Zero-based index of the decisive rule in the JSON array.
    pub rule_index: Option<usize>,
    /// Matching specificity, or absent for the default decision.
    pub specificity: Option<HttpSpecificity>,
}

impl AgentPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            bail!("unsupported policy schema_version (expected 1)");
        }
        if self.default != "deny" {
            bail!("policy default must be 'deny'");
        }
        if self.rules.is_empty() {
            bail!("policy rules must be non-empty");
        }
        for rule in &self.rules {
            if [&rule.action, &rule.decision]
                .iter()
                .any(|value| value.chars().any(char::is_control))
                || [&rule.host, &rule.method, &rule.path_prefix]
                    .iter()
                    .filter_map(|value| value.as_deref())
                    .any(|value| value.chars().any(char::is_control))
            {
                bail!("policy contains control characters");
            }
            if !rule.extra.is_empty() {
                bail!(
                    "unknown policy rule field '{}'; rule fields are action, decision, host, method, path_prefix, port",
                    rule.extra.keys().next().unwrap()
                );
            }
            if !matches!(rule.decision.as_str(), "allow" | "deny") {
                bail!(
                    "unknown policy decision '{}'; expected allow or deny",
                    rule.decision
                );
            }
            if !matches!(
                rule.action.as_str(),
                "http" | "network" | "file" | "command" | "mcp"
            ) {
                bail!(
                    "unknown policy action '{}'; expected http, network, file, command, or mcp",
                    rule.action
                );
            }
            let valid_host = || -> Result<()> {
                canonical_host(rule.host.as_deref().unwrap_or(""))?;
                Ok(())
            };
            match rule.action.as_str() {
                "http" => {
                    valid_host()?;
                    if rule.port.is_some() {
                        bail!("http rule does not accept port");
                    }
                    if rule.method.as_deref().is_some_and(|m| {
                        m.is_empty() || !m.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
                    }) {
                        bail!("HTTP method must be uppercase");
                    }
                    if rule
                        .path_prefix
                        .as_deref()
                        .is_some_and(|p| !p.starts_with('/') || p.chars().any(char::is_control))
                    {
                        bail!(
                            "HTTP path_prefix must start with '/' and contain no control characters"
                        );
                    }
                }
                "network" => {
                    valid_host()?;
                    if rule.port.is_none_or(|p| p == 0) {
                        bail!("network port must be between 1 and 65535");
                    }
                    if rule.method.is_some() || rule.path_prefix.is_some() {
                        bail!("network rule does not accept method or path_prefix");
                    }
                }
                _ => {
                    if rule.method.is_some() || rule.path_prefix.is_some() || rule.port.is_some() {
                        bail!("declared-only rule has unsupported fields");
                    }
                    if rule.host.as_deref().is_some_and(|h| !h.is_empty()) {
                        bail!("declared-only rules do not accept host");
                    }
                }
            }
        }
        Ok(())
    }
}

fn canonical_host(host: &str) -> Result<()> {
    if host.is_empty()
        || host.len() > 253
        || host.contains(['/', ':', '*', '@'])
        || host.chars().any(char::is_control)
    {
        bail!("host must be a canonical hostname without scheme, path, port, or wildcard");
    }
    let normalized = host.strip_suffix('.').unwrap_or(host);
    if normalized.is_empty()
        || normalized.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || label.starts_with('-')
                || label.ends_with('-')
        })
    {
        bail!("host must be a canonical lowercase hostname");
    }
    if normalized != host {
        bail!("host must be canonical (omit trailing dot)");
    }
    Ok(())
}

fn host_matches(rule: &str, host: &str) -> bool {
    rule == host
}

fn path_prefix_matches(prefix: &str, path: &str) -> bool {
    path == prefix
        || (path.starts_with(prefix)
            && (prefix.ends_with('/') || path.as_bytes().get(prefix.len()) == Some(&b'/')))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(s: &str) -> LoadedPolicy {
        let policy: AgentPolicy = serde_json::from_str(s).unwrap();
        policy.validate().unwrap();
        LoadedPolicy {
            hash: format!(
                "sha256:{:x}",
                Sha256::digest(serde_json::to_vec(&policy).unwrap())
            ),
            path: "policy.json".into(),
            policy,
        }
    }
    #[test]
    fn deny_by_default_and_match_http() {
        let p = parse(
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"http","decision":"allow","host":"api.openai.com","method":"POST","path_prefix":"/v1"}]}"#,
        );
        assert!(p.allows_http("api.openai.com", "POST", "/v1/responses"));
        assert!(!p.allows_http("api.openai.com", "GET", "/v1/responses"));
        assert!(!p.allows_http("elsewhere.test", "POST", "/v1/responses"));
    }
    #[test]
    fn deny_overrides_allow_and_last_match() {
        let p = parse(
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"http","decision":"allow","host":"api.openai.com"},{"action":"http","decision":"deny","host":"api.openai.com"}]}"#,
        );
        assert!(!p.allows_http("api.openai.com", "POST", "/"));
        let p = parse(
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"http","decision":"deny","host":"api.openai.com"},{"action":"http","decision":"allow","host":"api.openai.com"}]}"#,
        );
        assert!(!p.allows_http("api.openai.com", "POST", "/"));
        let p = parse(
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"http","decision":"allow","host":"api.openai.com"},{"action":"http","decision":"allow","host":"api.openai.com"}]}"#,
        );
        assert!(p.allows_http("api.openai.com", "POST", "/"));
        let p = parse(
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"http","decision":"deny","host":"api.openai.com"},{"action":"http","decision":"allow","host":"api.openai.com","method":"POST"}]}"#,
        );
        assert!(p.allows_http("api.openai.com", "POST", "/"));
        let p = parse(
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"http","decision":"deny","host":"api.openai.com","method":"POST"},{"action":"http","decision":"allow","host":"api.openai.com","method":"POST","path_prefix":"/v1"}]}"#,
        );
        assert!(p.allows_http("api.openai.com", "POST", "/v1/responses"));
    }

    #[test]
    fn path_prefix_requires_path_boundary() {
        let p = parse(
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"http","decision":"allow","host":"api.openai.com","path_prefix":"/v1"}]}"#,
        );
        assert!(p.allows_http("api.openai.com", "POST", "/v1"));
        assert!(p.allows_http("api.openai.com", "POST", "/v1/responses"));
        assert!(!p.allows_http("api.openai.com", "POST", "/v1evil"));
    }

    #[test]
    fn network_rules_are_not_runnable_yet() {
        let p = parse(
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"network","decision":"allow","host":"example.com","port":443}]}"#,
        );
        assert!(p.require_runnable().unwrap_err().to_string().contains(
            "network policy rules are not wired yet; use host policy grants or http rules"
        ));
    }
    #[test]
    fn rejects_invalid_policy_fields_and_values() {
        for s in [
            r#"{"schema_version":1,"default":"allow","rules":[{"action":"http","decision":"allow","host":"x.test"}]}"#,
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"http","decision":"allow","host":"https://x.test"}]}"#,
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"nope","decision":"allow"}]}"#,
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"http","decision":"allow","host":"x.test","what":true}]}"#,
        ] {
            if let Ok(policy) = serde_json::from_str::<AgentPolicy>(s) {
                assert!(policy.validate().is_err());
            }
        }
    }

    #[test]
    fn hash_is_stable_for_equivalent_json_field_order() {
        let a = parse(
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"http","decision":"allow","host":"api.openai.com","method":"POST"}]}"#,
        );
        let b = parse(
            r#"{"rules":[{"host":"api.openai.com","decision":"allow","method":"POST","action":"http"}],"default":"deny","schema_version":1}"#,
        );
        assert_eq!(a.hash, b.hash);
    }

    #[test]
    fn declared_only_rules_are_rejected_for_run() {
        let p = parse(
            r#"{"schema_version":1,"default":"deny","rules":[{"action":"command","decision":"deny"}]}"#,
        );
        assert!(
            p.require_runnable()
                .unwrap_err()
                .to_string()
                .contains("guest-side file/command/MCP enforcement is not implemented yet")
        );
    }
}
