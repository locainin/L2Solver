use super::*;
use crate::{
    artifact::FileRange,
    derivation::Operation,
    job::{MemoryBudget, MemoryClass},
    recovery::proposals::TransformEvidence,
};
use std::error::Error;

#[test]
fn duplicate_transform_origin_retains_operation_heap_bytes() -> Result<(), Box<dyn Error>> {
    let key = vec![0x5a_u8; 64];
    let key_cap = key.capacity();
    let operation = Operation::XorRepeat { key, offset: 0 };
    let origin = ArtifactOrigin::Transformation {
        parent_index: 0,
        input_range: FileRange {
            offset: 0,
            length: 4,
        },
        operation,
        evidence: TransformEvidence::HexSyntax { digit_count: 4 },
        cue_origins: Vec::new(),
    };
    assert_eq!(origin.owned_heap_bytes(), Some(key_cap));

    let budget = MemoryBudget::new(16 * 1024);
    let mut lease = Some(budget.try_reserve(MemoryClass::Executor, 0)?);
    let mut report = ArtifactAnalysis {
        source_sha256: String::new(),
        source_length: 4,
        artifacts: vec![AnalyzedArtifact {
            index: 0,
            origins: vec![ArtifactOrigin::Source],
            sha256: String::new(),
            signature_match_count: 0,
            signatures_scanned: false,
            validation: unsupported_validation(),
            bytes: b"abcd".to_vec(),
        }],
        status: AnalysisStatus::Complete,
        omissions: Vec::new(),
        region_transform_reports: Vec::new(),
        work_bytes: 0,
        zip_expanded_work_bytes: 0,
    };
    let bytes = b"abcd".to_vec();
    let candidate_charge = memory::sibling(&lease, bytes.capacity() + key_cap)?;
    let candidate = PendingArtifact {
        bytes,
        origin,
        depth: 1,
        memory: candidate_charge,
    };
    record_duplicate_origin(&mut report, candidate, 0, &mut lease)?;
    let charged = lease.as_ref().ok_or("missing lease")?.bytes();
    assert!(charged >= u64::try_from(key_cap)?);
    Ok(())
}
