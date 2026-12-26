//! Convert raw values into the validated domain model after policy checks.

use super::MachineSpec;
use super::ProjectDocument;
use super::schema::ProjectDocumentRaw;
use super::schema::RouteSpec;
use super::schema::ServiceSpec;
use super::schema::TargetSpec;

pub(super) fn normalize(raw: ProjectDocumentRaw) -> ProjectDocument {
    ProjectDocument {
        machines: raw
            .machines
            .into_iter()
            .map(|machine| {
                let resources = machine.resources;
                let policy = machine.policy;
                MachineSpec {
                    target: machine.target.map(|target| TargetSpec {
                        os: target.os,
                        arch: target.arch,
                    }),
                    depends_on: machine.depends_on,
                    services: machine
                        .services
                        .into_iter()
                        .filter_map(|service| {
                            u16::try_from(service.port).ok().map(|port| ServiceSpec {
                                name: service.name,
                                port,
                                protocol: service.protocol,
                            })
                        })
                        .collect(),
                    name: machine.name,
                    mode: machine.mode,
                    driver: machine.driver,
                    profile: machine.profile,
                    image: machine.image,
                    image_digest: machine.image_digest,
                    cpu: resources.as_ref().and_then(|r| r.cpu),
                    memory_mib: resources.as_ref().and_then(|r| r.memory_mib),
                    disk_gb: resources.as_ref().and_then(|r| r.disk_gb),
                    readiness: machine.readiness,
                    policy_network: policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref().map(|r| Some(r.mode.clone()))),
                    policy_transfer: policy
                        .as_ref()
                        .and_then(|p| p.transfer.as_ref().map(|r| Some(r.mode.clone()))),
                    policy_exec: policy
                        .as_ref()
                        .and_then(|p| p.exec.as_ref().map(|r| Some(r.mode.clone()))),
                    policy_tty: policy
                        .as_ref()
                        .and_then(|p| p.tty.as_ref().map(|r| Some(r.mode.clone()))),
                    ttl: machine.ttl,
                }
            })
            .collect(),
        routes: raw
            .routes
            .into_iter()
            .map(|route| RouteSpec {
                from: route.from,
                to: route.to,
                service: route.service,
            })
            .collect(),
    }
}
