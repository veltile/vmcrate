//! Validate dependency graphs and derive a deterministic start order.

use super::MachineSpec;
use super::PolicyLayer;
use super::Violation;
use super::schema::MachineRaw;

pub(super) fn validate_dependencies(machines: &[MachineRaw], violations: &mut Vec<Violation>) {
    for (index, machine) in machines.iter().enumerate() {
        for dependency in &machine.depends_on {
            if !machines.iter().any(|other| &other.name == dependency) {
                violations.push(Violation::new(
                    format!("machines[{index}].dependsOn"),
                    "unknown_dependency",
                    PolicyLayer::Project,
                ));
            }
        }
    }
    if has_dependency_cycle(machines) {
        violations.push(Violation::new(
            "machines.dependsOn",
            "dependency_cycle",
            PolicyLayer::Project,
        ));
    }
}

/// Depth-first cycle search over `dependsOn` edges. Edges to names that are
/// not machines of this document are ignored here (they are reported as
/// `unknown_dependency`) so one typo cannot mask a real cycle.
pub(super) fn has_dependency_cycle(machines: &[MachineRaw]) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Unvisited,
        Active,
        Done,
    }
    fn visit(index: usize, machines: &[MachineRaw], marks: &mut [Mark]) -> bool {
        marks[index] = Mark::Active;
        for dependency in &machines[index].depends_on {
            if let Some(next) = machines
                .iter()
                .position(|machine| &machine.name == dependency)
                .filter(|next| *next != index)
                && (marks[next] == Mark::Active
                    || (marks[next] == Mark::Unvisited && visit(next, machines, marks)))
            {
                return true;
            }
        }
        marks[index] = Mark::Done;
        false
    }
    let mut marks = vec![Mark::Unvisited; machines.len()];
    machines
        .iter()
        .enumerate()
        .any(|(index, _)| marks[index] == Mark::Unvisited && visit(index, machines, &mut marks))
}

/// Start order honouring `dependsOn`: every machine follows all of its
/// dependencies. Independent machines keep name order (the registry order),
/// so the result is deterministic for every document. The document is
/// already cycle-checked by [`super::validate::validate`]; a cycle here is a bug, so this
/// returns `None` rather than looping.
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn start_order(machines: &[MachineSpec]) -> Option<Vec<usize>> {
    let mut by_name: Vec<usize> = (0..machines.len()).collect();
    by_name.sort_by(|left, right| machines[*left].name.cmp(&machines[*right].name));
    let mut order = Vec::with_capacity(machines.len());
    let mut placed = vec![false; machines.len()];
    while order.len() < machines.len() {
        let next = by_name.iter().copied().find(|index| {
            !placed[*index]
                && machines[*index].depends_on.iter().all(|dependency| {
                    machines
                        .iter()
                        .position(|other| &other.name == dependency)
                        .is_some_and(|position| placed[position])
                })
        })?;
        placed[next] = true;
        order.push(next);
    }
    Some(order)
}
