use super::helpers::{
    ACTIVE_CLIENT, ACTIVE_SERVER, FtpEnv, PASSIVE_CLIENT, PASSIVE_SERVER, first_ep, first_sess,
    first_transfer,
};
use crate::application::ftp_association_support::{endpoint, scope, session};
use l2_discovery::NetworkAddress;
use l2_workbench::application::ftp::{
    FtpDataMode,
    association::{
        FtpAssociationStatus, FtpDataDirection, FtpEndpointAddressSource,
        FtpSessionAssociationStatus, FtpTransferAction, associate_data_sessions,
    },
};

#[test]
fn active_endpoint_exact_candidates_and_unmatched_later_ad() -> Result<(), &'static str> {
    let env = FtpEnv::active(17);
    let ad = env.c2s(b"PORT 192,0,2,10,7,138\r\n", 10)?;
    let retr = env.c2s(b"RETR /archive.bin\r\n", 20)?;
    let s1 = env.data(21, (ACTIVE_SERVER, 50_001), (ACTIVE_CLIENT, 1_930), false);
    let s2 = env.data(22, (ACTIVE_SERVER, 50_002), (ACTIVE_CLIENT, 1_930), false);
    let wrong = env.data(23, (ACTIVE_SERVER, 50_003), (ACTIVE_CLIENT, 1_931), false);

    let report = associate_data_sessions(
        &[ad.clone(), retr.clone()],
        &[
            env.data(21, (ACTIVE_SERVER, 50_001), (ACTIVE_CLIENT, 1_930), false),
            s2,
            wrong,
        ],
    );
    let t = first_transfer(&report)?;
    let ep = first_ep(&report)?;
    assert_eq!(
        (
            report.transfers.len(),
            t.action,
            t.status,
            ep.mode,
            ep.endpoint_packet,
            ep.address_source
        ),
        (
            1,
            FtpTransferAction::Retrieve,
            FtpAssociationStatus::Candidates,
            FtpDataMode::Active,
            10,
            FtpEndpointAddressSource::Advertised,
        )
    );
    assert_eq!(
        ep.sessions
            .iter()
            .map(|c| c.session_index)
            .collect::<Vec<_>>(),
        [0, 1]
    );
    assert!(ep.sessions.iter().all(|c| {
        c.direction == FtpDataDirection::ActiveControlPeerToEndpoint
            && !c.generation_ambiguous
            && !c.opened_before_transfer
            && c.initiator_matches_expected == Some(true)
            && !c.direction_ambiguous
            && c.association_status == FtpSessionAssociationStatus::Unique
    }));

    // Later unmatched advertisement does not erase earlier matching session.
    let unmatched = env.c2s(b"PORT 192,0,2,10,7,139\r\n", 11)?;
    let report = associate_data_sessions(&[ad, unmatched, retr], &[s1]);
    let t = first_transfer(&report)?;
    assert_eq!(
        (t.status, t.endpoint_candidates.len()),
        (FtpAssociationStatus::Candidates, 2)
    );
    assert_eq!(
        t.endpoint_candidates.first().map(|c| c.sessions.len()),
        Some(1)
    );
    assert!(
        t.endpoint_candidates
            .get(1)
            .is_some_and(|c| c.sessions.is_empty())
    );
    Ok(())
}

#[test]
fn epsv_control_peer_address_early_open_missing_initiator_and_empty_stream()
-> Result<(), &'static str> {
    let env = FtpEnv::passive(0);
    let epsv = env.s2c(b"229 Entering Extended Passive Mode (|||6446|)\r\n", 30)?;
    let stor = env.c2s(b"STOR /incoming.bin\r\n", 31)?;
    let ds = env.data(32, (PASSIVE_CLIENT, 42_001), (PASSIVE_SERVER, 6_446), false);

    let rep = associate_data_sessions(&[epsv, stor], &[ds]);
    let t = first_transfer(&rep)?;
    let ep = first_ep(&rep)?;
    assert_eq!(
        (
            t.action,
            t.status,
            ep.endpoint.address,
            ep.effective_address,
            ep.address_source,
            ep.sessions.len(),
            ep.sessions.first().map(|s| s.direction),
        ),
        (
            FtpTransferAction::Store,
            FtpAssociationStatus::Candidates,
            None,
            NetworkAddress::Ipv4(PASSIVE_SERVER),
            FtpEndpointAddressSource::ControlPeer,
            1,
            Some(FtpDataDirection::PassiveControlPeerToEndpoint),
        )
    );

    // Passive session opened between advertisement and transfer is retained.
    let ad = env.s2c(b"229 Entering Extended Passive Mode (|||6446|)\r\n", 70)?;
    let retr = env.c2s(b"RETR /archive.bin\r\n", 72)?;
    let mk_early = || env.data(71, (PASSIVE_CLIENT, 42_001), (PASSIVE_SERVER, 6_446), false);
    let rep = associate_data_sessions(&[ad.clone(), retr.clone()], &[mk_early()]);
    assert!(first_sess(&rep)?.opened_before_transfer);

    // Missing initiator marks direction ambiguous.
    let mut no_init = mk_early();
    no_init.initiator = None;
    let rep = associate_data_sessions(&[ad.clone(), retr.clone()], &[no_init]);
    let sc = first_sess(&rep)?;
    assert_eq!(
        (sc.initiator_matches_expected, sc.direction_ambiguous),
        (None, true)
    );

    // Empty stream is not an endpoint candidate.
    let mut empty = mk_early();
    if let Some(stream) = empty.directions.first_mut() {
        stream.packets.clear();
    }
    let rep = associate_data_sessions(&[ad, retr], &[empty]);
    assert_eq!(
        (first_transfer(&rep)?.status, first_ep(&rep)?.sessions.len()),
        (FtpAssociationStatus::NoExactSession, 0)
    );
    Ok(())
}

#[test]
fn exact_scope_without_nat_rewriting() -> Result<(), &'static str> {
    let env = FtpEnv::passive(21);
    let ad = env.s2c(b"227 Entering Passive Mode (10,0,0,8,25,76)\r\n", 40)?;
    let retr = env.c2s(b"RETR /archive.bin\r\n", 42)?;
    let wrong_scope = session(
        scope(22),
        43,
        endpoint(PASSIVE_CLIENT, 42_001),
        endpoint([10, 0, 0, 8], 6_476),
        false,
    );
    let before_ad = env.data(39, (PASSIVE_CLIENT, 42_002), ([10, 0, 0, 8], 6_476), false);
    let translated = env.data(44, (PASSIVE_CLIENT, 42_003), (PASSIVE_SERVER, 6_476), false);

    let rep = associate_data_sessions(&[ad, retr], &[wrong_scope, before_ad, translated]);
    assert_eq!(
        (first_transfer(&rep)?.status, first_ep(&rep)?.sessions.len()),
        (FtpAssociationStatus::NoExactSession, 0)
    );
    assert!(rep.limitations.iter().any(|l| l.contains("NAT")));
    Ok(())
}

#[test]
fn closed_vs_unclosed_passive_sessions_across_stores() -> Result<(), &'static str> {
    let env = FtpEnv::passive(0);
    let ad1 = env.s2c(b"227 Entering Passive Mode (203,0,113,8,234,96)\r\n", 10)?;
    let st1 = env.c2s(b"STOR first.bin\r\n", 20)?;
    let ad2 = env.s2c(b"227 Entering Passive Mode (203,0,113,8,234,97)\r\n", 30)?;
    let st2 = env.c2s(b"STOR second.bin\r\n", 40)?;

    let mut closed = env.data(
        21,
        (PASSIVE_CLIENT, 42_001),
        (PASSIVE_SERVER, 60_000),
        false,
    );
    let dir = closed.directions.get_mut(0).ok_or("missing dir")?;
    dir.end_observed = true;
    dir.packets.push(25);
    let next = env.data(
        41,
        (PASSIVE_CLIENT, 42_002),
        (PASSIVE_SERVER, 60_001),
        false,
    );

    let rep = associate_data_sessions(&[ad1.clone(), st1.clone(), ad2, st2], &[closed, next]);
    let second = rep.transfers.get(1).ok_or("missing second transfer")?;
    let stale = second.endpoint_candidates.first().ok_or("missing ep0")?;
    let fresh = second.endpoint_candidates.get(1).ok_or("missing ep1")?;
    assert_eq!(
        (
            rep.transfers.len(),
            stale.endpoint.port,
            stale.sessions.len(),
            fresh.endpoint.port,
            fresh.sessions.len(),
            fresh.sessions.first().map(|c| c.session_index),
        ),
        (2, 60_000, 0, 60_001, 1, Some(1))
    );

    // Unclosed passive session across multiple stores is ambiguous (ReusedAcrossTransfers).
    let st2_reuse = env.c2s(b"STOR second.bin\r\n", 30)?;
    let open = env.data(
        21,
        (PASSIVE_CLIENT, 42_001),
        (PASSIVE_SERVER, 60_000),
        false,
    );
    let rep = associate_data_sessions(&[ad1, st1, st2_reuse], &[open]);
    let c0 = first_sess(&rep)?;
    let c1 = rep
        .transfers
        .get(1)
        .and_then(|t| t.endpoint_candidates.first())
        .and_then(|e| e.sessions.first())
        .ok_or("missing second session")?;
    assert_eq!(
        (
            c0.session_index,
            c0.association_status,
            c1.association_status
        ),
        (
            c1.session_index,
            FtpSessionAssociationStatus::ReusedAcrossTransfers,
            FtpSessionAssociationStatus::ReusedAcrossTransfers,
        )
    );
    assert!(rep.limitations.iter().any(|l| {
        l.contains("An unended data session matching multiple FTP transfers is ambiguous")
    }));
    Ok(())
}

#[test]
fn completed_payload_ftp_mode_action() -> Result<(), &'static str> {
    let env = FtpEnv::passive(0);
    for (mode, action, ad_bytes, tr_bytes, payload_dir) in [
        (
            FtpDataMode::Active,
            FtpTransferAction::Retrieve,
            &b"PORT 198,51,100,9,234,96\r\n"[..],
            &b"RETR file.bin\r\n"[..],
            1,
        ),
        (
            FtpDataMode::Active,
            FtpTransferAction::Store,
            &b"PORT 198,51,100,9,234,96\r\n"[..],
            &b"STOR file.bin\r\n"[..],
            0,
        ),
        (
            FtpDataMode::Passive,
            FtpTransferAction::Retrieve,
            &b"227 Entering Passive Mode (203,0,113,8,234,96)\r\n"[..],
            &b"RETR file.bin\r\n"[..],
            1,
        ),
        (
            FtpDataMode::Passive,
            FtpTransferAction::Store,
            &b"227 Entering Passive Mode (203,0,113,8,234,96)\r\n"[..],
            &b"STOR file.bin\r\n"[..],
            0,
        ),
    ] {
        let (ad, mut ds) = match mode {
            FtpDataMode::Active => (
                env.c2s(ad_bytes, 10)?,
                env.data(21, (PASSIVE_SERVER, 21), (PASSIVE_CLIENT, 60_000), false),
            ),
            FtpDataMode::Passive => (
                env.s2c(ad_bytes, 10)?,
                env.data(
                    21,
                    (PASSIVE_CLIENT, 42_000),
                    (PASSIVE_SERVER, 60_000),
                    false,
                ),
            ),
        };
        let tr = env.c2s(tr_bytes, 30)?;
        let ended = ds.directions.get_mut(payload_dir).ok_or("missing dir")?;
        ended.end_observed = true;
        ended.packets.push(25);
        let rep = associate_data_sessions(&[ad, tr], &[ds]);
        let t = first_transfer(&rep)?;
        assert_eq!(
            (t.action, t.status, first_ep(&rep)?.sessions.len()),
            (action, FtpAssociationStatus::NoExactSession, 0),
            "{mode:?} {action:?}"
        );
    }
    Ok(())
}
