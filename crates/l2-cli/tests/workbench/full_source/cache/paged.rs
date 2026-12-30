use super::{load_cached_case, store_cached_case};
use l2_workbench::{
    evidence::{Case, MAX_NODE_DETAILS_BYTES, MAX_TOTAL_DETAILS_BYTES},
    investigation::BuildResult,
    job::{
        MemoryBudget,
        cache::{Cache, CacheReadPolicy, SourceIdentity, StageKey},
    },
    store::{Options, Store},
};
use serde_json::json;
use std::error::Error;

#[test]
fn oversized_native_cache_needs_caller_policy_and_live_memory() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let cache = Cache::open_at(
        tmp.path().join("cache"),
        tmp.path().join("state"),
        128 << 20,
    )?;
    let digest = l2_workbench::sha256(b"capture");
    let key = StageKey::new(
        "native_case",
        super::NATIVE_CASE_VERSION,
        "paged-test",
        &json!({}),
        &SourceIdentity::from_sha256(&digest)?,
        &[],
    )?;
    let mut case = Case::new();
    case.enable_paged_relationships();
    let source = case.add_source("input.pcap", "capture", 7, &digest, None)?;
    let details = json!("x".repeat(MAX_NODE_DETAILS_BYTES - 2));
    for _ in 0..=MAX_TOTAL_DETAILS_BYTES / MAX_NODE_DETAILS_BYTES {
        case.add_node("sample", None, vec![], details.clone())?;
    }
    let expected = BuildResult {
        case,
        complete: false,
    };
    store_cached_case(&cache, &key, &expected, None)?;
    let entry = cache
        .lookup(&key, CacheReadPolicy::CompleteOnly)?
        .ok_or("missing cache")?;
    assert!(entry.directory().join("case.sqlite").is_file());
    assert!(!entry.directory().join("case.graph.gz").exists());
    let store_dir = tempfile::tempdir()?;
    let mut store = Store::create(store_dir.path(), Options::default())?;
    let load = |store: &Store, id: &str| load_cached_case(&entry, id, store, cache.max_bytes());
    assert!(load(&store, &source).is_err());
    let denied = MemoryBudget::new(4 << 20);
    store.enable_paged_cases();
    store.set_memory_budget(denied.clone())?;
    assert!(load(&store, &source).is_err());
    assert_eq!(denied.snapshot()?.used_bytes, 0);
    drop(store);
    let mut reader = Store::open(store_dir.path(), Options::default())?;
    let budget = MemoryBudget::new(64 << 20);
    reader.set_memory_budget(budget.clone())?;
    reader.enable_paged_cases();
    assert!(load(&reader, "wrong source").is_err());
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    let restored = load(&reader, &source)?;
    assert_eq!(restored.case, expected.case);
    assert!(!restored.complete);
    assert!(budget.snapshot()?.used_bytes > 16 << 20);
    drop(restored);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}
