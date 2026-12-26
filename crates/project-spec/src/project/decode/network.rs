//! Decode declared services and directional routes.

use yaml_rust2::Yaml;

use super::scalar_string;
use crate::project::LoadError;
use crate::project::schema::RouteRaw;
use crate::project::schema::ServiceRaw;

// Structural debt (r11-s4c inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
pub(super) fn decode_services(value: &Yaml, index: usize) -> Result<Vec<ServiceRaw>, LoadError> {
    const ALLOWED: &[&str] = &["name", "port", "protocol"];
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value
        .as_vec()
        .ok_or_else(|| LoadError::Parse(format!("machines[{index}].services must be a list")))?;
    items
        .iter()
        .enumerate()
        .map(|(position, item)| {
            let field = format!("machines[{index}].services[{position}]");
            let hash = item
                .as_hash()
                .ok_or_else(|| LoadError::Parse(format!("{field} must be a mapping")))?;
            let mut service = ServiceRaw {
                name: String::new(),
                port: 0,
                protocol: String::new(),
            };
            let mut seen = Vec::new();
            for (key, value) in hash {
                let Some(name) = key.as_str() else {
                    return Err(LoadError::Parse(format!("{field} keys must be strings")));
                };
                if !ALLOWED.contains(&name) {
                    return Err(LoadError::Parse(format!(
                        "unknown field '{name}' at {field}"
                    )));
                }
                match name {
                    "name" => service.name = scalar_string(value, &format!("{field}.name"))?,
                    "port" => {
                        service.port = value.as_i64().ok_or_else(|| {
                            LoadError::Parse(format!("{field}.port must be an integer"))
                        })?;
                    }
                    "protocol" => {
                        service.protocol = scalar_string(value, &format!("{field}.protocol"))?;
                    }
                    _ => unreachable!("allowed-key list checked above"),
                }
                seen.push(name);
            }
            for required in ALLOWED {
                if !seen.contains(required) {
                    return Err(LoadError::Parse(format!(
                        "missing field '{required}' at {field}"
                    )));
                }
            }
            Ok(service)
        })
        .collect()
}

pub(super) fn decode_routes(value: &Yaml) -> Result<Vec<RouteRaw>, LoadError> {
    const ALLOWED: &[&str] = &["from", "to", "service"];
    let items = value
        .as_vec()
        .ok_or_else(|| LoadError::Parse("'routes' must be a list".into()))?;
    // Key order inside a mapping is not semantic: `routes` may precede
    // `machines`, so endpoint names are validated against the document in
    // `validate`, not here. This decoder only enforces shape.
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let field = format!("routes[{index}]");
            let hash = item
                .as_hash()
                .ok_or_else(|| LoadError::Parse(format!("{field} must be a mapping")))?;
            let mut route = RouteRaw {
                from: String::new(),
                to: String::new(),
                service: String::new(),
            };
            let mut seen = Vec::new();
            for (key, value) in hash {
                let Some(name) = key.as_str() else {
                    return Err(LoadError::Parse(format!("{field} keys must be strings")));
                };
                if !ALLOWED.contains(&name) {
                    return Err(LoadError::Parse(format!(
                        "unknown field '{name}' at {field}"
                    )));
                }
                let text = scalar_string(value, &format!("{field}.{name}"))?;
                match name {
                    "from" => route.from = text,
                    "to" => route.to = text,
                    "service" => route.service = text,
                    _ => unreachable!("allowed-key list checked above"),
                }
                seen.push(name);
            }
            for required in ALLOWED {
                if !seen.contains(required) {
                    return Err(LoadError::Parse(format!(
                        "missing field '{required}' at {field}"
                    )));
                }
            }
            Ok(route)
        })
        .collect()
}
