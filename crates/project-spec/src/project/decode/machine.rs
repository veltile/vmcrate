//! Decode machine declarations without applying policy.

use yaml_rust2::Yaml;

use super::network::decode_services;
use super::optional_string;
use super::optional_u32;
use super::scalar_string;
use crate::project::LoadError;
use crate::project::schema::MachinePolicyRaw;
use crate::project::schema::MachineRaw;
use crate::project::schema::PolicyRuleRaw;
use crate::project::schema::ResourcesRaw;
use crate::project::schema::TargetRaw;

// Structural debt (r11-s4c inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief / long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::excessive_nesting)]
#[allow(clippy::too_many_lines)]
pub(super) fn decode_machines(value: &Yaml) -> Result<Vec<MachineRaw>, LoadError> {
    const ALLOWED: &[&str] = &[
        "name",
        "mode",
        "driver",
        "profile",
        "image",
        "imageDigest",
        "resources",
        "readiness",
        "policy",
        "ttl",
        "target",
        "dependsOn",
        "services",
    ];
    let items = value
        .as_vec()
        .ok_or_else(|| LoadError::Parse("'machines' must be a list".into()))?;
    let mut machines = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let hash = item
            .as_hash()
            .ok_or_else(|| LoadError::Parse(format!("machines[{index}] must be a mapping")))?;
        let mut machine = MachineRaw {
            name: String::new(),
            mode: None,
            driver: None,
            profile: None,
            image: None,
            image_digest: None,
            resources: None,
            readiness: None,
            policy: None,
            ttl: None,
            target: None,
            depends_on: Vec::new(),
            services: Vec::new(),
        };
        for (key, value) in hash {
            let Some(name) = key.as_str() else {
                return Err(LoadError::Parse(format!(
                    "machines[{index}] keys must be strings"
                )));
            };
            if !ALLOWED.contains(&name) {
                return Err(LoadError::Parse(format!(
                    "unknown field '{name}' at machines[{index}]"
                )));
            }
            let field = format!("machines[{index}].{name}");
            match name {
                "name" => machine.name = scalar_string(value, &field)?,
                "mode" | "driver" | "profile" | "image" | "imageDigest" | "readiness" | "ttl" => {
                    let parsed = optional_string(value, &field)?;
                    match name {
                        "mode" => machine.mode = parsed,
                        "driver" => machine.driver = parsed,
                        "profile" => machine.profile = parsed,
                        "image" => machine.image = parsed,
                        "imageDigest" => machine.image_digest = parsed,
                        "readiness" => machine.readiness = parsed,
                        "ttl" => machine.ttl = parsed,
                        _ => unreachable!("matched above"),
                    }
                }
                "resources" => {
                    machine.resources = if value.is_null() {
                        None
                    } else {
                        Some(decode_resources(value, index)?)
                    };
                }
                "policy" => {
                    machine.policy = if value.is_null() {
                        None
                    } else {
                        Some(decode_policy(value, index)?)
                    };
                }
                "target" => {
                    machine.target = if value.is_null() {
                        None
                    } else {
                        Some(decode_target(value, index)?)
                    };
                }
                "dependsOn" => machine.depends_on = decode_depends_on(value, index)?,
                "services" => machine.services = decode_services(value, index)?,
                _ => unreachable!("allowed-key list checked above"),
            }
        }
        machines.push(machine);
    }
    Ok(machines)
}

fn decode_resources(value: &Yaml, index: usize) -> Result<ResourcesRaw, LoadError> {
    const ALLOWED: &[&str] = &["cpu", "memory_mib", "disk_gb"];
    let hash = value.as_hash().ok_or_else(|| {
        LoadError::Parse(format!("machines[{index}].resources must be a mapping"))
    })?;
    let mut resources = ResourcesRaw {
        cpu: None,
        memory_mib: None,
        disk_gb: None,
    };
    for (key, value) in hash {
        let Some(name) = key.as_str() else {
            return Err(LoadError::Parse(format!(
                "machines[{index}].resources keys must be strings"
            )));
        };
        if !ALLOWED.contains(&name) {
            return Err(LoadError::Parse(format!(
                "unknown field '{name}' at machines[{index}].resources"
            )));
        }
        let field = format!("machines[{index}].resources.{name}");
        let parsed = optional_u32(value, &field)?;
        match name {
            "cpu" => resources.cpu = parsed,
            "memory_mib" => resources.memory_mib = parsed,
            "disk_gb" => resources.disk_gb = parsed,
            _ => unreachable!("allowed-key list checked above"),
        }
    }
    Ok(resources)
}

fn decode_policy(value: &Yaml, index: usize) -> Result<MachinePolicyRaw, LoadError> {
    const ALLOWED: &[&str] = &["network", "transfer", "exec", "tty"];
    let hash = value
        .as_hash()
        .ok_or_else(|| LoadError::Parse(format!("machines[{index}].policy must be a mapping")))?;
    let mut policy = MachinePolicyRaw {
        network: None,
        transfer: None,
        exec: None,
        tty: None,
        null_rules: Vec::new(),
    };
    for (key, value) in hash {
        let Some(name) = key.as_str() else {
            return Err(LoadError::Parse(format!(
                "machines[{index}].policy keys must be strings"
            )));
        };
        if !ALLOWED.contains(&name) {
            return Err(LoadError::Parse(format!(
                "unknown field '{name}' at machines[{index}].policy"
            )));
        }
        if value.is_null() {
            policy.null_rules.push(name.to_owned());
            continue;
        }
        let rule_hash = value.as_hash().ok_or_else(|| {
            LoadError::Parse(format!("machines[{index}].policy.{name} must be a mapping"))
        })?;
        for (rule_key, rule_value) in rule_hash {
            let Some(rule_name) = rule_key.as_str() else {
                return Err(LoadError::Parse(format!(
                    "machines[{index}].policy.{name} keys must be strings"
                )));
            };
            if rule_name != "mode" {
                return Err(LoadError::Parse(format!(
                    "unknown field '{rule_name}' at machines[{index}].policy.{name}"
                )));
            }
            let mode = scalar_string(rule_value, &format!("machines[{index}].policy.{name}.mode"))?;
            let rule = PolicyRuleRaw { mode };
            match name {
                "network" => policy.network = Some(rule),
                "transfer" => policy.transfer = Some(rule),
                "exec" => policy.exec = Some(rule),
                "tty" => policy.tty = Some(rule),
                _ => unreachable!("allowed-key list checked above"),
            }
        }
    }
    Ok(policy)
}

fn decode_target(value: &Yaml, index: usize) -> Result<TargetRaw, LoadError> {
    const ALLOWED: &[&str] = &["os", "arch"];
    let hash = value
        .as_hash()
        .ok_or_else(|| LoadError::Parse(format!("machines[{index}].target must be a mapping")))?;
    let mut target = TargetRaw {
        os: String::new(),
        arch: String::new(),
    };
    let mut seen = Vec::new();
    for (key, value) in hash {
        let Some(name) = key.as_str() else {
            return Err(LoadError::Parse(format!(
                "machines[{index}].target keys must be strings"
            )));
        };
        if !ALLOWED.contains(&name) {
            return Err(LoadError::Parse(format!(
                "unknown field '{name}' at machines[{index}].target"
            )));
        }
        let field = format!("machines[{index}].target.{name}");
        match name {
            "os" => target.os = scalar_string(value, &field)?,
            "arch" => target.arch = scalar_string(value, &field)?,
            _ => unreachable!("allowed-key list checked above"),
        }
        seen.push(name);
    }
    for required in ALLOWED {
        if !seen.contains(required) {
            return Err(LoadError::Parse(format!(
                "missing field '{required}' at machines[{index}].target"
            )));
        }
    }
    Ok(target)
}

fn decode_depends_on(value: &Yaml, index: usize) -> Result<Vec<String>, LoadError> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value
        .as_vec()
        .ok_or_else(|| LoadError::Parse(format!("machines[{index}].dependsOn must be a list")))?;
    items
        .iter()
        .enumerate()
        .map(|(position, item)| {
            scalar_string(item, &format!("machines[{index}].dependsOn[{position}]"))
        })
        .collect()
}
