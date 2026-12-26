//! Fresh Linux ARM64 generation ledger schema. No migration, no provider
//! permission, no IPC. These values are commitments supplied by synthetic
//! fixtures until a separate held native verifier exists.

mod ledger;
mod schema;
mod storage;

#[cfg(test)]
mod tests;
