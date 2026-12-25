use super::{
    COMPETITOR_UPDATE_BATCH, DiscoveryCandidate, DiscoveryPlan, DiscoverySample, StoreOptions,
    StoreWriter, discover_samples_to_store,
};
use crate::{
    carrier::{
        Ambiguity,
        discovery::{DiscoveryMapping, DiscoveryResultStore, ResetMode, SampleOrder},
    },
    derivation::BitRemainder,
    evidence::SourceRange,
};

fn seed_candidate_template(
    opts: StoreOptions,
) -> Result<DiscoveryCandidate, Box<dyn std::error::Error>> {
    let seed_dir = tempfile::tempdir()?;
    let bytes = [0xAA_u8; 16];
    let sample = DiscoverySample {
        id: 1,
        session_id: 1,
        sequence: 1,
        source_scope: "scope".to_owned(),
        direction: "dir".to_owned(),
        local_identity: "local".to_owned(),
        bytes: &bytes,
        mappings: vec![DiscoveryMapping {
            offset: 0,
            range: SourceRange {
                source: format!("sha256:{}", crate::sha256(&bytes)),
                packet: Some(1),
                offset: 0,
                length: bytes.len() as u64,
            },
        }],
        ambiguity: Ambiguity::None,
    };
    let plan = DiscoveryPlan {
        widths: vec![8],
        phases: vec![0],
        start_offsets: vec![0],
        reset_modes: vec![ResetMode::PerSample],
        sample_orders: vec![SampleOrder::InputOrder],
        remainder: BitRemainder::Drop,
        constraints: Vec::new(),
        max_input_bytes: 4096,
        max_work_bytes: 1024 * 1024,
        max_candidates: 4,
        minimum_printable_run_bytes: 4,
        max_report_bytes: 64 * 1024,
    };
    discover_samples_to_store(&[sample], &plan, seed_dir.path(), opts)?;
    DiscoveryResultStore::open(seed_dir.path(), opts.max_disk_bytes)?.candidate(0)
}

#[test]
fn finalize_competitor_counts_paginates_groups_and_candidates()
-> Result<(), Box<dyn std::error::Error>> {
    let opts = StoreOptions {
        max_output_bytes: 1024 * 1024,
        max_disk_bytes: 4 * 1024 * 1024,
    };
    let template = seed_candidate_template(opts)?;
    let dir = tempfile::tempdir()?;
    let mut writer = StoreWriter::create(dir.path(), opts)?;
    let mut next_id = 0_usize;

    // Exceed COMPETITOR_UPDATE_BATCH candidates inside a single competing group
    let big_group_size = COMPETITOR_UPDATE_BATCH + 6;
    let big_digest = crate::sha256(b"big-group");
    for _ in 0..big_group_size {
        let mut candidate = template.clone();
        candidate.id = next_id;
        if let Some(discovery) = candidate.discovery.as_mut() {
            discovery.output_sha256 = Some(big_digest.clone());
        }
        writer.insert_candidate(&candidate)?;
        next_id += 1;
    }

    // Exceed COMPETITOR_UPDATE_BATCH distinct competing groups to exercise outer pagination
    let extra_groups = COMPETITOR_UPDATE_BATCH + 2;
    for group_index in 0..extra_groups {
        let group_digest = crate::sha256(format!("pair-group-{group_index}").as_bytes());
        for _ in 0..2 {
            let mut candidate = template.clone();
            candidate.id = next_id;
            if let Some(discovery) = candidate.discovery.as_mut() {
                discovery.output_sha256 = Some(group_digest.clone());
            }
            writer.insert_candidate(&candidate)?;
            next_id += 1;
        }
    }

    // Keep one unique candidate that must remain at competitor_count == 1
    let singleton_id = next_id;
    let mut singleton = template;
    singleton.id = singleton_id;
    if let Some(discovery) = singleton.discovery.as_mut() {
        discovery.output_sha256 = Some(crate::sha256(b"singleton"));
    }
    writer.insert_candidate(&singleton)?;

    writer.finalize_competitor_counts()?;

    let mut stmt = writer.connection.prepare(
        "SELECT candidate_id, payload, payload_sha256 FROM candidates ORDER BY candidate_id",
    )?;
    let mut rows = stmt.query([])?;
    let mut checked = 0_usize;
    while let Some(row) = rows.next()? {
        let id = row.get::<_, usize>(0)?;
        let payload = row.get::<_, String>(1)?;
        let stored_sha = row.get::<_, String>(2)?;
        assert_eq!(crate::sha256(payload.as_bytes()), stored_sha);
        let parsed: DiscoveryCandidate = serde_json::from_str(&payload)?;
        let expected = if id < big_group_size {
            big_group_size
        } else if id < singleton_id {
            2
        } else {
            1
        };
        assert_eq!(parsed.competitor_count, expected);
        checked += 1;
    }
    assert_eq!(checked, singleton_id + 1);
    Ok(())
}
