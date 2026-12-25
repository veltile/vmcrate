use super::projection::LaunchRule;
use crate::application::project::{ProjectScopeKey, RunKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};

const MAX_ROUTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RouteError {
    InvalidPolicy,
    Denied,
    UnknownPeer,
    Stale,
    Limit,
    Hold,
}

pub(super) type RouteResult<T> = Result<T, RouteError>;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Grant {
    source: String,
    destination: String,
    service: String,
}

/// The only admitted destination protocol is a registered TCP service.
/// There is no host address or arbitrary port argument.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ServicePort(pub(super) u16);

#[derive(Clone, Debug)]
pub(super) struct RoutePolicy {
    pub(super) scope: ProjectScopeKey,
    pub(super) epoch: [u8; 32],
    grants: HashMap<Grant, ServicePort>,
    linux_boot_peers: HashSet<String>,
}

impl RoutePolicy {
    /// Derive grants and epoch from the same validated manifest bytes.
    pub(super) fn compile(scope: ProjectScopeKey, source: &str) -> RouteResult<Self> {
        if source.len() > 1024 * 1024 {
            return Err(RouteError::Limit);
        }
        let document = crate::project::load_str(source).map_err(|_| RouteError::InvalidPolicy)?;
        if document.routes.len() > MAX_ROUTES {
            return Err(RouteError::Limit);
        }
        // First boot projection is deliberately narrower than the generic
        // manifest policy. An actual provider admission remains independent.
        let linux_boot_peers = document
            .machines
            .iter()
            .filter(|machine| {
                machine.mode.as_deref() == Some("micro")
                    && machine.driver.as_deref() == Some("micro")
                    && machine
                        .target
                        .as_ref()
                        .is_some_and(|target| target.os == "linux" && target.arch == "arm64")
                    && machine
                        .policy_network
                        .as_ref()
                        .and_then(|policy| policy.as_deref())
                        == Some("deny")
                    && valid_launch_name(&machine.name)
            })
            .map(|machine| machine.name.clone())
            .collect();
        let mut grants = HashMap::new();
        for route in &document.routes {
            let service = document
                .machines
                .iter()
                .find(|machine| machine.name == route.to)
                .and_then(|machine| {
                    machine
                        .services
                        .iter()
                        .find(|service| service.name == route.service)
                })
                .filter(|service| service.protocol == "tcp" && service.port != 0)
                .ok_or(RouteError::InvalidPolicy)?;
            let grant = Grant {
                source: route.from.clone(),
                destination: route.to.clone(),
                service: route.service.clone(),
            };
            if grant.source == grant.destination
                || grants.insert(grant, ServicePort(service.port)).is_some()
            {
                return Err(RouteError::InvalidPolicy);
            }
        }
        Ok(Self {
            scope,
            epoch: Sha256::digest(source.as_bytes()).into(),
            grants,
            linux_boot_peers,
        })
    }

    pub(super) fn authorize(
        &self,
        source: &RunKey,
        destination: &RunKey,
        service: &str,
    ) -> RouteResult<ServicePort> {
        if !self.owns(source) || !self.owns(destination) || source.machine == destination.machine {
            return Err(RouteError::Denied);
        }
        let grant = Grant {
            source: source.machine.machine.clone(),
            destination: destination.machine.machine.clone(),
            service: service.to_owned(),
        };
        self.grants.get(&grant).copied().ok_or(RouteError::Denied)
    }

    /// Bounded per-VM boot rules for the explicit NIC-denied Linux profile.
    /// Do not silently collapse two manifest service aliases into one
    /// indistinguishable wire port or authorize a rule on another profile.
    pub(super) fn launch_rules(&self, run: &RunKey) -> RouteResult<Vec<LaunchRule>> {
        if !self.owns(run) || !self.linux_boot_peers.contains(&run.machine.machine) {
            return Err(RouteError::Denied);
        }
        let mut rules = BTreeSet::new();
        for (grant, service) in &self.grants {
            if grant.source != run.machine.machine && grant.destination != run.machine.machine {
                continue;
            }
            if !self.linux_boot_peers.contains(&grant.source)
                || !self.linux_boot_peers.contains(&grant.destination)
                || !rules.insert(LaunchRule {
                    source: grant.source.clone(),
                    destination: grant.destination.clone(),
                    port: service.0,
                })
            {
                return Err(RouteError::InvalidPolicy);
            }
        }
        if rules.is_empty() {
            return Err(RouteError::Denied);
        }
        if rules.len() > 8 {
            return Err(RouteError::Limit);
        }
        Ok(rules.into_iter().collect())
    }

    fn owns(&self, run: &RunKey) -> bool {
        run.machine.scope == self.scope && attempt_key(&run.generation) && attempt_key(&run.attempt)
    }
}

fn attempt_key(value: &str) -> bool {
    value.len() == 32
        && value != "00000000000000000000000000000000"
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Exact local app/engine leaf spelling. Reserve both provider and app namespaces.
fn valid_launch_name(name: &str) -> bool {
    crate::security::check_vm_name(name).is_ok()
        && name.len() <= 24
        && name == name.to_ascii_lowercase()
        && ![
            "images",
            "logs",
            "reservations",
            "locks",
            "receipts",
            "terminals",
            "vz-stop",
            "firecracker",
        ]
        .contains(&name)
}
