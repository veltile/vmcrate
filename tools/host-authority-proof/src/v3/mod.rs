//! Fresh Linux ARM64 generation ledger schema. No migration, no provider
//! permission, no IPC. These values are commitments supplied by synthetic
//! fixtures until a separate held native verifier exists.

mod host_resources;
mod ledger;
mod schema;
mod storage;

#[cfg(test)]
mod tests;

pub(crate) use storage::{
    AuthenticatedCreate, CreateSession, NativeCreateOutcome, NativeDispatchState,
    NativeOperationCustody, NativeOwnedOperationOutcome, NativeWorkerCustody, RootJournal,
    initialize_root,
};
