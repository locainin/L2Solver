use super::*;
use l2_workbench::artifact::CodeLinkSourceVerification;
use serde_json::Value;

#[test]
fn tracks_source_verification_independently() -> TestResult {
    let binary = super::super::support::minimal_elf()?;
    let receipt = receipt_for(&binary)?;
    let map_src = b"runtime map source";
    let module_map = one_mapping(&receipt, map_src, default_mapping());
    let (trace, corrs) = trace_evidence(Some(0x7000_0002), true);
    let doc_hash = l2_workbench::sha256(&serde_json::to_vec(&module_map)?);
    for (binary_bytes, mapping_source_bytes) in [
        (None, None),
        (Some(binary.as_slice()), None),
        (None, Some(map_src.as_slice())),
        (Some(binary.as_slice()), Some(map_src.as_slice())),
    ] {
        let report = artifact::link_code_to_trace(
            &receipt,
            &module_map,
            &trace,
            &corrs,
            &CodeLinkSourceChecks {
                mapping_document_sha256: &doc_hash,
                binary_bytes,
                mapping_source_bytes,
            },
            CodeLinkLimits::default(),
        )?;
        let expected = CodeLinkSourceVerification {
            binary_source_verified: binary_bytes.is_some(),
            mapping_source_verified: mapping_source_bytes.is_some(),
        };
        assert_eq!(report.source_verification, expected);
        let output = serde_json::to_value(&report)?;
        // Existing command consumers receive the same flat boolean fields
        assert_eq!(
            (
                output.get("binary_source_verified"),
                output.get("mapping_source_verified"),
                output.get("source_verification"),
            ),
            (
                Some(&Value::Bool(expected.binary_source_verified)),
                Some(&Value::Bool(expected.mapping_source_verified)),
                None,
            )
        );
    }
    Ok(())
}
