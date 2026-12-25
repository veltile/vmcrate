use crate::application::project::{ProjectScopeKey, RunKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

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

    fn owns(&self, run: &RunKey) -> bool {
        run.machine.scope == self.scope && attempt_key(&run.generation) && attempt_key(&run.attempt)
    }
}

fn attempt_key(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
