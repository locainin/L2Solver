use l2_workbench::artifact::{
    self, AnalysisReceipt, ArtifactError, FunctionRejectionReason, MAX_R2_CODE_BYTES,
    MAX_R2_FUNCTION_BYTES,
};
use std::error::Error;

use super::support::minimal_elf;

const ENTRYPOINTS: &[u8] = br#"[{"paddr":256,"vaddr":4194304,"type":"program"}]"#;
const IMPORTS: &[u8] = br#"[{"ordinal":1,"bind":"GLOBAL","type":"FUNC","name":"network_send"}]"#;
const XREFS: &[u8] =
    br#"[{"from":4194305,"addr":4194560,"type":"CALL","refname":"sym.imp.network_send"}]"#;
const EMPTY: &[u8] = b"[]";

type TestResult = Result<(), Box<dyn Error>>;

fn import_functions(bytes: &[u8], functions: &[u8]) -> Result<AnalysisReceipt, ArtifactError> {
    let hash = l2_workbench::sha256(bytes);
    artifact::import_r2_json(bytes, &hash, "6.2.2", EMPTY, functions, EMPTY, EMPTY)
}

#[test]
fn r2_json_source_function_bytes() -> TestResult {
    let bytes = minimal_elf()?;
    let expected_hash = l2_workbench::sha256(&bytes);
    let receipt = artifact::import_r2_json(
        &bytes,
        &expected_hash,
        "6.2.2",
        ENTRYPOINTS,
        br#"[{"addr":4194304,"name":"sym.process_frame","size":8}]"#,
        IMPORTS,
        XREFS,
    )?;
    assert_eq!(
        (
            receipt.source_sha256.as_str(),
            receipt.tool.name.as_str(),
            receipt.tool.version.as_str(),
            receipt.complete,
            receipt.rejected_functions.len(),
        ),
        (expected_hash.as_str(), "radare2", "6.2.2", true, 0)
    );
    let func = receipt.functions.first().ok_or("mapped function missing")?;
    let expected_code =
        l2_workbench::sha256(bytes.get(0x100..0x108).ok_or("fixture bytes missing")?);
    assert_eq!(
        (
            func.file_offset,
            func.code_bytes_hex.as_str(),
            func.code_sha256.as_str()
        ),
        (0x100, "9091929394959697", expected_code.as_str())
    );
    assert_eq!(
        func.external_observations
            .first()
            .and_then(|o| o.reference_name.as_deref()),
        Some("sym.imp.network_send")
    );
    Ok(())
}

#[test]
fn mixed_oversized_and_aggregate_function_rejections() -> TestResult {
    let bytes = minimal_elf()?;
    let mixed = serde_json::to_vec(&serde_json::json!([
        {"addr": 4_194_304, "name": "mapped", "size": 8},
        {"addr": 999_999, "name": "unmapped", "size": 8}
    ]))?;
    let receipt = import_functions(&bytes, &mixed)?;
    let rej = receipt
        .rejected_functions
        .first()
        .ok_or("unmapped rejection missing")?;
    assert_eq!(
        (
            receipt.complete,
            receipt.functions.len(),
            receipt.functions.first().map(|f| f.name.as_str()),
            rej.name.as_str(),
            rej.address,
            rej.length,
            rej.reason,
        ),
        (
            false,
            1,
            Some("mapped"),
            "unmapped",
            999_999,
            8,
            FunctionRejectionReason::UnmappedAddress
        )
    );

    let oversized = u64::try_from(MAX_R2_FUNCTION_BYTES)? + 1;
    let funcs = serde_json::to_vec(&serde_json::json!([
        {"addr": 4_194_304, "name": "too_large", "size": oversized},
        {"addr": 4_194_304, "name": "mapped", "size": 8}
    ]))?;
    let receipt = import_functions(&bytes, &funcs)?;
    let rej = receipt
        .rejected_functions
        .first()
        .ok_or("oversized rejection missing")?;
    assert_eq!(
        (
            receipt.complete,
            receipt.functions.len(),
            rej.reason,
            rej.length
        ),
        (
            false,
            1,
            FunctionRejectionReason::FunctionSizeLimit,
            oversized
        )
    );
    Ok(())
}

#[test]
fn aggregate_function_code_limit_rejects_excess_functions() -> TestResult {
    let mut large_elf = minimal_elf()?;
    let mapped = MAX_R2_CODE_BYTES
        .checked_add(MAX_R2_FUNCTION_BYTES)
        .ok_or("mapping overflow")?;
    large_elf.resize(
        0x100_usize.checked_add(mapped).ok_or("image overflow")?,
        0x90,
    );
    let mapped_u64 = u64::try_from(mapped)?;
    super::support::put_u64(&mut large_elf, 96, mapped_u64)?;
    super::support::put_u64(&mut large_elf, 104, mapped_u64)?;
    let max_count = MAX_R2_CODE_BYTES / MAX_R2_FUNCTION_BYTES;
    let records: Vec<_> = (0..=max_count)
        .map(|i| serde_json::json!({"addr": 4_194_304, "name": format!("function_{i}"), "size": MAX_R2_FUNCTION_BYTES}))
        .collect();
    let receipt = import_functions(&large_elf, &serde_json::to_vec(&records)?)?;
    assert_eq!(
        (
            receipt.functions.len(),
            receipt.rejected_functions.len(),
            receipt.rejected_functions.first().map(|f| f.reason),
            receipt.complete,
        ),
        (
            max_count,
            1,
            Some(FunctionRejectionReason::AggregateCodeLimit),
            false
        )
    );
    Ok(())
}

#[test]
fn stale_hash_malformed_and_oversized_r2_payloads_rejected() -> TestResult {
    let bytes = minimal_elf()?;
    let hash = l2_workbench::sha256(&bytes);
    let stale = l2_workbench::sha256(b"different original source");
    assert!(matches!(
        artifact::import_r2_json(&bytes, &stale, "6.2.2", EMPTY, EMPTY, EMPTY, EMPTY),
        Err(ArtifactError::SourceHashMismatch)
    ));
    assert!(matches!(
        artifact::import_r2_json(&bytes, &hash, "6.2.2", b"not json", EMPTY, EMPTY, EMPTY),
        Err(ArtifactError::InvalidR2Json { .. })
    ));
    let large = vec![b' '; artifact::MAX_R2_JSON_BYTES + 1];
    assert!(matches!(
        artifact::import_r2_json(&bytes, &hash, "6.2.2", &large, EMPTY, EMPTY, EMPTY),
        Err(ArtifactError::R2JsonTooLarge { .. })
    ));
    Ok(())
}
