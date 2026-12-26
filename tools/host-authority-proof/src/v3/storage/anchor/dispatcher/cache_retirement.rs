//! Scoped single-catalog cache retirement under the exclusive root journal.
//! The engine retirement proof does not itself release the cache charge.
mod assets;
mod journal;
use super::{
    custody::{HeldRootScope, SealedRecord},
    hash, hex,
    receipt_proof::VerifiedPurgeEngine,
    runtime::VerifiedCacheAdmission,
};
use crate::{
    Decision, Refusal,
    ledger::Digest,
    v3::schema::{Target, TerminalProof},
};
pub(super) use assets::CacheSeal;
use assets::{Cache, RetiredCache};
use journal::ImmutableRecord;
use serde::Serialize;
use serde_json::Value;
use std::ffi::CString;

#[derive(Serialize)]
struct Intent<'a> {
    schema: &'static str,
    dispatch_id: Digest,
    dispatch_record_sha256: Digest,
    target_sha256: Digest,
    terminal_v3_sha256: Digest,
    engine_completion_sha256: Digest,
    engine_plan_sha256: Digest,
    engine_ledger_tip_sha256: Digest,
    cid_release_sha256: Digest,
    scope_key: &'a str,
    runtime_id: &'a str,
    image_sha256: Digest,
    cache: &'a CacheSeal,
}
#[derive(Serialize)]
struct Completion {
    schema: &'static str,
    intent_sha256: Digest,
    dispatch_id: Digest,
    target_sha256: Digest,
    engine_completion_sha256: Digest,
    cache_absent: bool,
}

/// Only the exact, private root GC transaction can construct this value.
/// No permission to delete other files, no replay or recovery writer.
pub(super) struct VerifiedCacheRetirement {
    target: Target,
    dispatch_hash: Digest,
    engine_completion: Digest,
    retired: RetiredCache,
    intent: ImmutableRecord,
    completion: ImmutableRecord,
}
impl VerifiedCacheRetirement {
    pub(super) fn sha256(&self) -> Digest {
        self.completion.digest()
    }
    pub(super) fn revalidate(&self, context: &CacheContext<'_>) -> Decision<()> {
        let CacheContext {
            scope,
            target,
            dispatch,
            prior,
            purge,
            ..
        } = context;
        if &self.target != *target
            || self.dispatch_hash != dispatch.digest
            || self.engine_completion != purge.completion_sha256()
        {
            return Err(Refusal::Identity);
        }
        dispatch.require()?;
        purge.revalidate(scope, target, prior)?;
        self.intent.require(scope)?;
        self.completion.require(scope)?;
        self.retired.require(scope)
    }
}
fn witness(record: &Value, field: &str) -> Decision<Digest> {
    let digest: Digest =
        serde_json::from_value(record[field].clone()).map_err(|_| Refusal::Corrupt)?;
    if digest == [0; 32] {
        return Err(Refusal::Identity);
    }
    Ok(digest)
}
pub(super) struct CacheContext<'a> {
    pub(super) scope: &'a HeldRootScope,
    pub(super) target: &'a Target,
    pub(super) dispatch: &'a SealedRecord,
    pub(super) prior: &'a TerminalProof,
    pub(super) purge: &'a VerifiedPurgeEngine,
    pub(super) original_cache: &'a CacheSeal,
}
pub(super) struct CacheRequest<'a> {
    pub(super) admission: &'a VerifiedCacheAdmission<'a>,
    pub(super) context: CacheContext<'a>,
}
impl CacheRequest<'_> {
    fn require(&self) -> Decision<()> {
        let c = &self.context;
        crate::custody::require_root_namespace().map_err(|_| Refusal::Identity)?;
        self.admission.require_for(
            c.target,
            c.dispatch.digest,
            c.prior.terminal_v3_sha256,
            c.purge.completion_sha256(),
        )?;
        c.scope.require()?;
        c.dispatch.require()?;
        c.purge.revalidate(c.scope, c.target, c.prior)
    }
}
struct DispatchBinding {
    id: Digest,
    target_sha256: Digest,
    inputs: [Digest; 2],
}
fn dispatch_binding(c: &CacheContext<'_>) -> Decision<DispatchBinding> {
    extract_binding(c.scope, c.target, c.dispatch)
}
fn extract_binding(
    scope: &HeldRootScope,
    target: &Target,
    dispatch: &SealedRecord,
) -> Decision<DispatchBinding> {
    let record: Value = serde_json::from_slice(&dispatch.bytes()?).map_err(|_| Refusal::Corrupt)?;
    let id = witness(&record, "dispatch_id")?;
    if record["engine_spawn_sha256"] != serde_json::json!(target.spec_sha256)
        || record["runtime_id"] != scope.runtime_id
        || record["root_scope_key"] != scope.key
        || record["boot_id"] != target.boot_id
    {
        return Err(Refusal::Identity);
    }
    let target_sha256 = hash(&serde_json::to_vec(target).map_err(|_| Refusal::Corrupt)?);
    if witness(&record, "v3_target_sha256")? != target_sha256 {
        return Err(Refusal::Identity);
    }
    let inputs = [
        witness(&record, "kernel_sha256")?,
        witness(&record, "rootfs_sha256")?,
    ];
    Ok(DispatchBinding {
        id,
        target_sha256,
        inputs,
    })
}
/// Capture original directory/asset inode seals while both cache hardlinks
/// are still present in the exact first committed jail. No descriptors escape.
pub(super) fn capture_ready_cache(
    scope: &HeldRootScope,
    target: &Target,
    dispatch: &SealedRecord,
) -> Decision<CacheSeal> {
    dispatch.require()?;
    let binding = extract_binding(scope, target, dispatch)?;
    let cache = Cache::open(scope, target, binding.id, binding.inputs, 2)?;
    cache.require_jail_links(scope, &target.attempt)?;
    dispatch.require()?;
    Ok(cache.seal().clone())
}
pub(super) fn require_ready_cache(
    scope: &HeldRootScope,
    target: &Target,
    original: &CacheSeal,
) -> Decision<()> {
    assets::require_origin(scope, target, original)
}
fn matches_pinned(cache: &CacheSeal, pinned: &[super::receipt_proof::PinnedAsset; 2]) -> bool {
    cache
        .assets
        .iter()
        .zip(pinned)
        .all(|(asset, node)| asset.seal == node.seal() && asset.sha256 == node.sha256())
}

fn fresh_names(parent: &std::fs::File, id: Digest) -> Decision<(CString, CString)> {
    if id == [0; 32] {
        return Err(Refusal::Identity);
    }
    let intent_name = CString::new(format!("{}.cache-retire-intent.json", hex(id)))
        .map_err(|_| Refusal::Identity)?;
    let completed_name =
        CString::new(format!("{}.cache-retired.json", hex(id))).map_err(|_| Refusal::Identity)?;
    assets::absent(parent, &intent_name)?;
    assets::absent(parent, &completed_name)?;
    Ok((intent_name, completed_name))
}
/// Persist a durable intent before moving or unlinking anything; a prior
/// intent or completion (even an identical one) refuses a second execution.
/// Caller owns exclusive `RootJournal` operation lock and has independently
/// proved original worker reaped plus provider cgroup empty. The operation
/// does not remove administrator-enrolled catalog input assets.
pub(super) fn retire_cache(req: CacheRequest<'_>) -> Decision<VerifiedCacheRetirement> {
    let CacheContext {
        scope,
        target,
        dispatch,
        prior,
        purge,
        original_cache,
    } = &req.context;
    req.require()?;
    let DispatchBinding {
        id,
        target_sha256,
        inputs,
    } = dispatch_binding(&req.context)?;
    let (intent_name, completed_name) = fresh_names(&scope.dispatch.file, id)?;
    let cache = Cache::open(scope, target, id, inputs, 1)?;
    if cache.seal() != *original_cache || !matches_pinned(cache.seal(), purge.pinned_assets()) {
        return Err(Refusal::Identity);
    }
    let intent = Intent {
        schema: "veltile.dev/root-cache-retirement-intent/v1",
        dispatch_id: id,
        dispatch_record_sha256: dispatch.digest,
        target_sha256,
        terminal_v3_sha256: prior.terminal_v3_sha256,
        engine_completion_sha256: purge.completion_sha256(),
        engine_plan_sha256: purge.plan_sha256(),
        engine_ledger_tip_sha256: purge.ledger_tip_sha256(),
        cid_release_sha256: purge.cid_release_sha256(),
        scope_key: &scope.key,
        runtime_id: &scope.runtime_id,
        image_sha256: target.binding.image_sha256,
        cache: cache.seal(),
    };
    req.require()?;
    cache.require_initial(scope)?;
    let intent = ImmutableRecord::publish(scope, &intent_name, &intent)?;
    let retired = execute_retirement(&req, cache, &intent)?;
    let completion = Completion {
        schema: "veltile.dev/root-cache-retirement-completion/v1",
        intent_sha256: intent.digest(),
        dispatch_id: id,
        target_sha256,
        engine_completion_sha256: purge.completion_sha256(),
        cache_absent: true,
    };
    req.require()?;
    intent.require(scope)?;
    retired.require(scope)?;
    let completion = ImmutableRecord::publish(scope, &completed_name, &completion)?;
    let verified = VerifiedCacheRetirement {
        target: (**target).clone(),
        dispatch_hash: dispatch.digest,
        engine_completion: purge.completion_sha256(),
        retired,
        intent,
        completion,
    };
    verified.revalidate(&req.context)?;
    req.require()?;
    Ok(verified)
}
fn execute_retirement(
    req: &CacheRequest<'_>,
    cache: Cache,
    intent: &ImmutableRecord,
) -> Decision<RetiredCache> {
    req.require()?;
    intent.require(req.context.scope)?;
    cache.move_to_stage(req.context.scope)?;
    req.require()?;
    intent.require(req.context.scope)?;
    cache.remove_kernel(req.context.scope)?;
    req.require()?;
    intent.require(req.context.scope)?;
    cache.remove_rootfs(req.context.scope)?;
    req.require()?;
    intent.require(req.context.scope)?;
    cache.remove_stage(req.context.scope)?;
    cache.finish(req.context.scope)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cache_retirement_refuses_any_existing_or_partial_intent_or_receipt() {
        let path =
            std::env::temp_dir().join(format!("veltile-cache-fence-test-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        {
            let root = std::fs::File::open(&path).unwrap();
            let id = [23; 32];
            let (intent, completion) = fresh_names(&root, id).unwrap();
            assert!(fresh_names(&root, [0; 32]).is_err());
            let intent = path.join(intent.to_str().unwrap());
            let completion = path.join(completion.to_str().unwrap());
            std::fs::write(&intent, b"partial").unwrap();
            assert!(fresh_names(&root, id).is_err());
            std::fs::remove_file(&intent).unwrap();
            std::fs::write(&completion, b"retained").unwrap();
            assert!(fresh_names(&root, id).is_err());
        }
        std::fs::remove_dir_all(path).unwrap();
    }
}
