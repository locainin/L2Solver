use super::super::artifact_collection::{
    AddOutcome::{Duplicate, Omitted, SameOrigin, Stored},
    ArtifactCollection, ArtifactLimits, ArtifactProvenance,
    OmissionReason::ArtifactCount,
};
use super::support::{
    TestResult, add, arr_len, assert_subset, lim, manifest_artifacts, new_col, provenance,
    two_udp_flows,
};
use crate::workbench::full_source::acquire_full_source_in;
use l2_workbench::{job::MemoryBudget, reconstruction::Limits};
use serde_json::{Value, json};
use std::{fs, io};

#[test]
fn flat_names_digest_collisions_and_manifest_order() -> TestResult {
    let (_d1, mut c1) = new_col(ArtifactLimits::default())?;
    for name in ["", ".", "..", "nested/name", r"nested\name", "bad\nname"] {
        let err = add(&mut c1, b"object", name).err().ok_or("rejected")?;
        let io_err = err.downcast_ref::<io::Error>().ok_or("not io::Error")?;
        assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
        let msg = io_err.to_string();
        assert_eq!(msg, "artifact file name must be a safe flat name");
    }

    let (d2, mut c2) = new_col(ArtifactLimits::default())?;
    let (digest, prov) = ("a".repeat(64), provenance());
    assert_eq!(
        c2.add_bytes_with_digest(b"one", &digest, "first.bin", &prov, None)?,
        Stored
    );
    assert_eq!(
        c2.add_bytes_with_digest(b"two", &digest, "second.bin", &prov, None)?,
        Stored
    );
    assert_eq!(c2.coverage().unique_artifacts_retained, 2);
    let names = c2.file_names()?;
    assert_eq!(names.len(), 2);
    let bodies: Vec<_> = names
        .iter()
        .map(|n| fs::read(d2.path().join(n)))
        .collect::<Result<_, _>>()?;
    assert!(bodies.contains(&b"one".to_vec()) && bodies.contains(&b"two".to_vec()));

    let (_d3, mut c3) = new_col(ArtifactLimits::default())?;
    add(&mut c3, b"first", "one.bin")?;
    add(&mut c3, b"second", "two.bin")?;
    let entries = manifest_artifacts(&mut c3)?;
    for (i, (n, b)) in [("one.bin", b"first".as_slice()), ("two.bin", b"second")]
        .into_iter()
        .enumerate()
    {
        let e = entries.get(i).ok_or("missing entry")?;
        assert_eq!(e.get("file"), Some(&Value::from(n)));
        assert_eq!(
            e.get("sha256").and_then(Value::as_str),
            Some(l2_workbench::sha256(b).as_str())
        );
    }
    assert_eq!(
        entries.first().and_then(|e| arr_len(e, "provenance")),
        Some(1)
    );
    Ok(())
}

#[test]
fn same_origin_suppression_and_discarded_provenance_budget() -> TestResult {
    let (_d1, mut c1) = new_col(ArtifactLimits::default())?;
    assert_eq!(add(&mut c1, b"same bytes", "first.bin")?, Stored);
    assert_eq!(add(&mut c1, b"same bytes", "second.bin")?, SameOrigin);
    assert_subset(
        &c1.coverage(),
        &json!({
            "references_selected": 2, "references_retained": 1, "references_omitted": 0,
            "same_origin_references_suppressed": 1, "duplicate_byte_references_grouped": 0
        }),
    )?;
    assert_eq!(c1.file_names()?.len(), 1);

    let (_d2, mut c2) = new_col(ArtifactLimits::default())?;
    let desc = "x".repeat(32 * 1024);
    let mut origin = provenance();
    origin.canonical_origin = json!({"category": "test", "description": &desc});
    origin.description = Some(desc);
    let full = MemoryBudget::new(2 * 1024 * 1024);
    assert_eq!(
        c2.add_bytes(b"same bytes", "first.bin", &origin, Some(&full))?,
        Stored
    );
    assert_eq!(full.snapshot()?.used_bytes, 0);
    let mut before = Vec::new();
    c2.write_manifest_artifacts(&mut before)?;

    // The identity fits, while its byte-array representation plus the full record does not
    let tight = MemoryBudget::new(128 * 1024);
    assert_eq!(
        c2.add_bytes(b"same bytes", "second.bin", &origin, Some(&tight))?,
        SameOrigin
    );
    assert_eq!(tight.snapshot()?.used_bytes, 0);
    assert_eq!(c2.coverage().same_origin_references_suppressed, 1);
    let mut after = Vec::new();
    c2.write_manifest_artifacts(&mut after)?;
    assert_eq!(after, before);
    Ok(())
}

#[test]
fn colliding_origin_index_still_compares_exact_identity() -> TestResult {
    use sha2::{Digest, Sha256};

    let (dir, mut col) = new_col(ArtifactLimits::default())?;
    let digest = "a".repeat(64);
    let mk = |d: &str| {
        let mut p = provenance();
        p.description = Some(d.into());
        p.canonical_origin = json!({"description": d});
        p
    };
    let (first, second) = (mk("first"), mk("second"));
    assert_eq!(
        col.add_bytes_with_digest(b"same bytes", &digest, "first.bin", &first, None)?,
        Stored
    );

    // Point the second digest at the first row to exercise the collision comparison
    let odir = dir
        .path()
        .join(".l2solver-artifact-index")
        .join(format!("{:020}-{digest}", b"same bytes".len()))
        .join("entry-00000000000000000000.origins");
    let hash = |p: &ArtifactProvenance| -> TestResult<String> {
        Ok(l2_core::hex::encode_hex(&Sha256::digest(
            serde_json::to_vec(&p.canonical_origin)?,
        )))
    };
    fs::copy(odir.join(hash(&first)?), odir.join(hash(&second)?))?;
    assert_eq!(
        col.add_bytes_with_digest(b"same bytes", &digest, "second.bin", &second, None)?,
        Duplicate
    );
    assert_eq!(
        col.add_bytes_with_digest(b"same bytes", &digest, "third.bin", &second, None)?,
        SameOrigin
    );
    let arts = manifest_artifacts(&mut col)?;
    let origins = arts
        .first()
        .and_then(|a| a.get("provenance"))
        .and_then(Value::as_array)
        .ok_or("missing")?;
    assert_eq!(origins.len(), 2);
    assert_eq!(
        origins.first().and_then(|o| o.get("description")),
        Some(&json!("first"))
    );
    assert_eq!(
        origins.get(1).and_then(|o| o.get("description")),
        Some(&json!("second"))
    );
    Ok(())
}

#[test]
fn exact_limit_keeps_source_complete() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (cap, stg) = (dir.path().join("flows.pcap"), dir.path().join("staging"));
    fs::create_dir(&stg)?;
    let bytes = two_udp_flows()?;
    fs::write(&cap, &bytes)?;
    let mut col = ArtifactCollection::new(&stg, lim(1, 3, 8, 16 * 1024))?;
    let mut visited = 0_usize;
    let src = acquire_full_source_in(&cap, &stg, Limits::default(), |_| {
        let (name, body, want) = match visited {
            0 => ("first.bin", b"one".as_slice(), Stored),
            1 => ("second.bin", b"two".as_slice(), Omitted(ArtifactCount)),
            _ => return Err("unexpected flow".into()),
        };
        if add(&mut col, body, name)? != want {
            return Err("unexpected admission outcome".into());
        }
        visited += 1;
        Ok(())
    })?;
    assert_eq!(
        (src.source.bytes, src.source.packet_records, visited),
        (u64::try_from(bytes.len())?, 2, 2)
    );
    assert_eq!((src.analysis.flows, src.analysis.incomplete_flows), (2, 0));
    assert_subset(
        &col.coverage(),
        &json!({
            "references_selected": 2, "references_retained": 1, "references_omitted": 1,
            "unique_artifacts_retained": 1, "artifact_bytes_retained": 3, "count_limit_omissions": 1
        }),
    )
}
