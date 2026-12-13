use super::{
    TestResult, collect_flows, collect_relationships, dns, frames, ingest_frames, open_db,
    temp_store, udp, vlan,
};

#[test]
fn repeated_and_distinct_vlan_scopes_are_normalized() -> TestResult {
    let (tmp, mut store) = temp_store()?;
    for (label, seq) in [("first", 100), ("second", 200)] {
        ingest_frames(
            &mut store,
            label,
            &[
                udp(false, &dns(false))?,
                udp(true, &dns(true))?,
                frames::tcp(false, seq, 2, b"")?,
            ],
        )?;
    }
    let conn = open_db(tmp.path())?;
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM scopes", [], |r| r.get::<_, u64>(0))?,
        1
    );
    for table in ["flows", "dns_addresses", "shared_facts"] {
        let q = format!("SELECT COUNT(*) FROM {table} WHERE typeof(scope)!='integer'");
        assert_eq!(conn.query_row(&q, [], |r| r.get::<_, u64>(0))?, 0);
    }
    assert_eq!(collect_relationships(&store, None)?.len(), 2);
    store.verify_sources()?;

    // Distinct VLANs stay separate while matching VLANs share scope and flow
    let (tmp2, mut s2) = temp_store()?;
    let packet = frames::tcp(false, 100, 2, b"")?;
    let source = ingest_frames(
        &mut s2,
        "vlans",
        &[vlan(&packet, 7)?, vlan(&packet, 8)?, vlan(&packet, 7)?],
    )?;
    assert_eq!(s2.inventory()?.flows, 2);
    assert_eq!(
        s2.packet(&source.source_id, 1)?.flow,
        s2.packet(&source.source_id, 3)?.flow
    );
    assert_ne!(
        s2.packet(&source.source_id, 1)?.flow,
        s2.packet(&source.source_id, 2)?.flow
    );
    let scopes: Vec<_> = collect_flows(&s2)?
        .into_iter()
        .map(|f| Ok(serde_json::to_value(f)?.get("scope").cloned()))
        .collect::<Result<_, Box<dyn std::error::Error>>>()?;
    assert_eq!(
        scopes,
        [
            Some(
                serde_json::json!({"section":0,"interface":0,"vlan_ids":[[33024,7]],"vlan_aux":null})
            ),
            Some(
                serde_json::json!({"section":0,"interface":0,"vlan_ids":[[33024,8]],"vlan_aux":null})
            ),
        ]
    );
    assert_eq!(
        open_db(tmp2.path())?
            .query_row("SELECT COUNT(*) FROM scopes", [], |r| r.get::<_, u64>(0))?,
        2
    );
    s2.verify_sources()?;
    Ok(())
}

#[test]
fn verification_rejects_tampered_and_unused_scope_rows() -> TestResult {
    for sql in [
        "UPDATE scopes SET value=X'7b7d'",
        "INSERT INTO scopes(value) VALUES(X'7b7d')",
    ] {
        let (tmp, mut store) = temp_store()?;
        ingest_frames(&mut store, "scope", &[frames::tcp(false, 1, 2, b"")?])?;
        open_db(tmp.path())?.execute(sql, [])?;
        assert!(store.verify_sources().is_err(), "accepted: {sql}");
    }
    Ok(())
}
