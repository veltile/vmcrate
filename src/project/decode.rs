//! Strict decoding of YAML document shape.

mod machine;
mod network;

use yaml_rust2::Yaml;

use super::LoadError;
use super::schema::ProjectDocumentRaw;
use machine::decode_machines;
use network::decode_routes;

pub(super) fn decode_document(root: &Yaml) -> Result<ProjectDocumentRaw, LoadError> {
    const ALLOWED: &[&str] = &["apiVersion", "kind", "machines", "routes"];
    let hash = root
        .as_hash()
        .ok_or_else(|| LoadError::Parse("the document must be a mapping".into()))?;
    let mut api_version = None;
    let mut kind = None;
    let mut machines = Vec::new();
    let mut routes = Vec::new();
    for (key, value) in hash {
        let Some(name) = key.as_str() else {
            return Err(LoadError::Parse("document keys must be strings".into()));
        };
        if !ALLOWED.contains(&name) {
            return Err(LoadError::Parse(format!(
                "unknown field '{name}' at the document root"
            )));
        }
        match name {
            "apiVersion" => api_version = Some(scalar_string(value, "apiVersion")?),
            "kind" => kind = Some(scalar_string(value, "kind")?),
            "machines" => machines = decode_machines(value)?,
            "routes" => {
                routes = if value.is_null() {
                    Vec::new()
                } else {
                    decode_routes(value)?
                }
            }
            _ => unreachable!("allowed-key list checked above"),
        }
    }
    Ok(ProjectDocumentRaw {
        api_version: api_version
            .ok_or_else(|| LoadError::Parse("missing field 'apiVersion'".into()))?,
        kind: kind.ok_or_else(|| LoadError::Parse("missing field 'kind'".into()))?,
        machines,
        routes,
    })
}

fn scalar_string(value: &Yaml, field: &str) -> Result<String, LoadError> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| LoadError::Parse(format!("{field} must be a string")))
}

fn optional_string(value: &Yaml, field: &str) -> Result<Option<String>, LoadError> {
    if value.is_null() {
        // An explicit null reads as absence in v1alpha1 (documented).
        return Ok(None);
    }
    scalar_string(value, field).map(Some)
}

fn optional_u32(value: &Yaml, field: &str) -> Result<Option<u32>, LoadError> {
    if value.is_null() {
        return Ok(None);
    }
    let parsed = value
        .as_i64()
        .ok_or_else(|| LoadError::Parse(format!("{field} must be a non-negative integer")))?;
    u32::try_from(parsed)
        .map(Some)
        .map_err(|_| LoadError::Parse(format!("{field} must fit in u32")))
}
