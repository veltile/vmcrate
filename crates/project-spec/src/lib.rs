//! Pure Veltile project schema, validation and canonical Create target.
//! No filesystem reads, account inspection, provider dispatch or CLI policy.
#![forbid(unsafe_code)]

mod broker;
mod project;

pub use broker::{
    BrokerExpected, BrokerManifestError, CanonicalWorkerSpec, validate_broker_manifest,
    validate_broker_manifest_with_exec,
};
pub use project::{
    API_VERSION, DriverName, LoadError, MachineSpec, PolicyLayer, ProjectDocument, RouteSpec,
    ServiceSpec, TargetSpec, Violation, classify_driver, load_str, start_order, valid_name_token,
};
