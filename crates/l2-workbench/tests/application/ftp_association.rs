use super::ftp_association_support::{endpoint, event, event_in_episode, scope, session};
use l2_discovery::NetworkAddress;
use l2_workbench::{
    application::{
        ByteRange, ParseContext, ParseStatus,
        ftp::{
            FtpDataMode,
            association::{
                FtpAssociationReport, FtpAssociationStatus, FtpControlEvent, FtpDataDirection,
                FtpEndpointAddressSource, FtpEndpointCandidate, FtpSessionAssociationStatus,
                FtpSessionCandidate, FtpTransferAction, FtpTransferAssessment,
                MAX_ASSOCIATED_SESSIONS, MAX_CONTROL_EVENTS, MAX_ENDPOINT_CANDIDATES,
                MAX_SESSION_CANDIDATES, associate_data_sessions,
            },
        },
    },
    reconstruction::TcpSession,
};

const COMPLETE: ParseContext = ParseContext {
    start_known: true,
    end_observed: true,
};
const UNKNOWN_START: ParseContext = ParseContext {
    start_known: false,
    end_observed: true,
};

const ACTIVE_CLIENT: [u8; 4] = [192, 0, 2, 10];
const ACTIVE_SERVER: [u8; 4] = [192, 0, 2, 20];
const PASSIVE_CLIENT: [u8; 4] = [198, 51, 100, 9];
const PASSIVE_SERVER: [u8; 4] = [203, 0, 113, 8];

struct FtpEnv {
    vlan: u16,
    client_ip: [u8; 4],
    client_port: u16,
    server_ip: [u8; 4],
}

impl FtpEnv {
    const fn active(vlan: u16) -> Self {
        Self {
            vlan,
            client_ip: ACTIVE_CLIENT,
            client_port: 40_000,
            server_ip: ACTIVE_SERVER,
        }
    }

    const fn passive(vlan: u16) -> Self {
        Self {
            vlan,
            client_ip: PASSIVE_CLIENT,
            client_port: 42_000,
            server_ip: PASSIVE_SERVER,
        }
    }

    fn c2s(&self, bytes: &[u8], pkt: u32) -> Result<FtpControlEvent, &'static str> {
        self.c2s_ctx(bytes, pkt, COMPLETE)
    }

    fn c2s_ctx(
        &self,
        bytes: &[u8],
        pkt: u32,
        ctx: ParseContext,
    ) -> Result<FtpControlEvent, &'static str> {
        event(
            bytes,
            pkt,
            endpoint(self.client_ip, self.client_port),
            endpoint(self.server_ip, 21),
            scope(self.vlan),
            ctx,
        )
    }

    fn c2s_ep(&self, bytes: &[u8], pkt: u32, ep: u32) -> Result<FtpControlEvent, &'static str> {
        event_in_episode(
            bytes,
            pkt,
            ep,
            endpoint(self.client_ip, self.client_port),
            endpoint(self.server_ip, 21),
            scope(self.vlan),
            COMPLETE,
        )
    }

    fn s2c(&self, bytes: &[u8], pkt: u32) -> Result<FtpControlEvent, &'static str> {
        event(
            bytes,
            pkt,
            endpoint(self.server_ip, 21),
            endpoint(self.client_ip, self.client_port),
            scope(self.vlan),
            COMPLETE,
        )
    }

    fn data(
        &self,
        pkt: u32,
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        gen_ambig: bool,
    ) -> TcpSession {
        session(
            scope(self.vlan),
            pkt,
            endpoint(src.0, src.1),
            endpoint(dst.0, dst.1),
            gen_ambig,
        )
    }
}

fn first_transfer(r: &FtpAssociationReport) -> Result<&FtpTransferAssessment, &'static str> {
    r.transfers.first().ok_or("missing transfer assessment")
}

fn first_ep(r: &FtpAssociationReport) -> Result<&FtpEndpointCandidate, &'static str> {
    first_transfer(r)?
        .endpoint_candidates
        .first()
        .ok_or("missing endpoint candidate")
}

fn first_sess(r: &FtpAssociationReport) -> Result<&FtpSessionCandidate, &'static str> {
    first_ep(r)?
        .sessions
        .first()
        .ok_or("missing session candidate")
}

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

#[test]
fn endpoint_fact_isolation_ordering_and_no_port_guessing() -> Result<(), &'static str> {
    let env = FtpEnv::active(0);
    // 1. Different control episodes are not reused.
    let rep = associate_data_sessions(
        &[
            env.c2s_ep(b"PORT 192,0,2,10,7,138\r\n", 80, 1)?,
            env.c2s_ep(b"RETR /archive.bin\r\n", 81, 2)?,
        ],
        &[env.data(82, (ACTIVE_SERVER, 50_001), (ACTIVE_CLIENT, 1_930), false)],
    );
    assert_eq!(
        (
            first_transfer(&rep)?.status,
            first_transfer(&rep)?.endpoint_candidates.len()
        ),
        (FtpAssociationStatus::NoPriorEndpointFact, 0)
    );

    // 2. Different client tuple is not reused (active & passive).
    let other = FtpEnv {
        client_port: 40_001,
        ..FtpEnv::active(0)
    };
    let retr = env.c2s(b"RETR /archive.bin\r\n", 81)?;
    for ad in [
        other.c2s(b"PORT 192,0,2,10,7,138\r\n", 80)?,
        other.s2c(b"227 Entering Passive Mode (192,0,2,20,7,138)\r\n", 80)?,
    ] {
        let rep = associate_data_sessions(&[ad, retr.clone()], &[]);
        assert_eq!(
            (
                first_transfer(&rep)?.status,
                first_transfer(&rep)?.endpoint_candidates.len()
            ),
            (FtpAssociationStatus::NoPriorEndpointFact, 0)
        );
    }

    // 3. Same-packet byte-range ordering & future-packet advertisement vs earlier transfer.
    let make_pair = |ad_pkt, ad_r, tr_pkt, tr_r| -> Result<Vec<FtpControlEvent>, &'static str> {
        let mut ad = env.c2s(b"PORT 192,0,2,10,7,138\r\n", ad_pkt)?;
        let mut tr = env.c2s(b"RETR /archive.bin\r\n", tr_pkt)?;
        ad.range = ad_r;
        tr.range = tr_r;
        Ok(vec![ad, tr])
    };
    let ordered = associate_data_sessions(
        &make_pair(90, ByteRange::new(10, 20), 90, ByteRange::new(30, 16))?,
        &[],
    );
    let reversed = associate_data_sessions(
        &make_pair(90, ByteRange::new(30, 20), 90, ByteRange::new(10, 16))?,
        &[],
    );
    assert_eq!(
        (
            first_transfer(&ordered)?.status,
            first_transfer(&ordered)?.endpoint_candidates.len(),
            first_transfer(&reversed)?.status,
            first_transfer(&reversed)?.endpoint_candidates.len(),
        ),
        (
            FtpAssociationStatus::NoExactSession,
            1,
            FtpAssociationStatus::NoPriorEndpointFact,
            0,
        )
    );

    // 4. Transfer alone (no port guessing) & future advertisement with smaller byte range.
    let alone = associate_data_sessions(&[env.c2s(b"RETR /archive.bin\r\n", 60)?], &[]);
    let mut future = make_pair(61, ByteRange::new(0, 25), 60, ByteRange::new(100, 20))?;
    future.swap(0, 1);
    let fut_rep = associate_data_sessions(&future, &[]);
    for rep in [alone, fut_rep] {
        assert_eq!(
            (
                first_transfer(&rep)?.status,
                first_transfer(&rep)?.endpoint_candidates.len()
            ),
            (FtpAssociationStatus::NoPriorEndpointFact, 0)
        );
    }
    Ok(())
}

#[test]
fn ambiguity_flags_for_control_boundaries_and_generation() -> Result<(), &'static str> {
    let env = FtpEnv::active(0);
    let mut amb_ad = env.c2s(b"PORT 192,0,2,10,7,138\r\n", 91)?;
    amb_ad.status = ParseStatus::Ambiguous;
    let ok_tr = env.c2s(b"RETR /first.bin\r\n", 92)?;
    let ok_ad = env.c2s(b"PORT 192,0,2,10,7,138\r\n", 93)?;
    let mut amb_tr = env.c2s(b"RETR /second.bin\r\n", 94)?;
    amb_tr.status = ParseStatus::Ambiguous;
    for events in [[amb_ad, ok_tr], [ok_ad, amb_tr]] {
        let rep = associate_data_sessions(&events, &[]);
        assert!(first_transfer(&rep)?.boundary_ambiguous);
    }

    let rep = associate_data_sessions(
        &[
            env.c2s_ctx(b"PORT 192,0,2,10,7,138\r\n", 50, UNKNOWN_START)?,
            env.c2s_ctx(b"RETR /archive.bin\r\n", 51, UNKNOWN_START)?,
        ],
        &[env.data(52, (ACTIVE_SERVER, 50_001), (ACTIVE_CLIENT, 1_930), true)],
    );
    let t = first_transfer(&rep)?;
    assert_eq!(
        (t.status, t.boundary_ambiguous),
        (FtpAssociationStatus::Candidates, true)
    );
    assert_eq!(first_ep(&rep)?.sessions.len(), 1);
    assert!(first_sess(&rep)?.generation_ambiguous);
    Ok(())
}

#[test]
fn input_limits_and_omission_flags() -> Result<(), &'static str> {
    let env = FtpEnv::passive(0);
    let retr = env.c2s(b"RETR /archive.bin\r\n", 20)?;
    let many_events = vec![retr.clone(); MAX_CONTROL_EVENTS + 1];
    let many_sessions: Vec<_> = (0..=MAX_ASSOCIATED_SESSIONS)
        .map(|_| {
            env.data(
                21,
                ([192, 0, 2, 1], 40_000),
                ([192, 0, 2, 2], 40_001),
                false,
            )
        })
        .collect();
    let one = [retr];
    for (events, sessions, exp_ev, exp_se) in [
        (&many_events[..], &[][..], 1, 0),
        (&one[..], &many_sessions[..], 0, 1),
    ] {
        let rep = associate_data_sessions(events, sessions);
        let t = first_transfer(&rep)?;
        assert_eq!(
            (
                rep.omitted_events,
                rep.omitted_sessions,
                t.status,
                t.truncated,
                rep.complete
            ),
            (
                exp_ev,
                exp_se,
                FtpAssociationStatus::UnresolvedLimit,
                true,
                false
            )
        );
    }

    // Omission flags without any transfer assessed.
    let active = FtpEnv::active(0);
    let ev_lim = u32::try_from(MAX_CONTROL_EVENTS).map_err(|_| "ev limit")?;
    let ad_events: Vec<_> = (0..=ev_lim)
        .map(|p| active.c2s(b"PORT 192,0,2,10,7,138\r\n", p + 1))
        .collect::<Result<_, _>>()?;
    let empty = associate_data_sessions(&[], &[]);
    let om_ev = associate_data_sessions(&ad_events, &[]);
    let om_se = associate_data_sessions(&[], &many_sessions);
    assert_eq!(
        (
            empty.complete,
            om_ev.complete,
            om_ev.omitted_events,
            om_se.complete,
            om_se.omitted_sessions
        ),
        (true, false, 1, false, 1)
    );
    Ok(())
}

#[test]
fn global_session_and_endpoint_candidate_budgets() -> Result<(), &'static str> {
    // 1. Session candidate global budget.
    let env = FtpEnv::passive(0);
    let mut events = vec![env.s2c(b"227 Entering Passive Mode (203,0,113,8,234,96)\r\n", 10)?];
    for i in 0..5_u32 {
        events.push(env.c2s(b"STOR file.bin\r\n", 20 + i * 10)?);
    }
    let sessions: Vec<_> = (0..MAX_ASSOCIATED_SESSIONS)
        .map(|_| {
            env.data(
                21,
                (PASSIVE_CLIENT, 42_001),
                (PASSIVE_SERVER, 60_000),
                false,
            )
        })
        .collect();
    let rep = associate_data_sessions(&events, &sessions);
    let retained: usize = rep
        .transfers
        .iter()
        .filter_map(|t| t.endpoint_candidates.first())
        .map(|e| e.sessions.len())
        .sum();
    let last = rep.transfers.last().ok_or("missing last")?;
    let last_ep = last.endpoint_candidates.first().ok_or("missing last ep")?;
    assert_eq!(
        (
            retained,
            rep.omitted_session_candidates,
            rep.complete,
            last.truncated,
            last_ep.sessions.len(),
            last_ep.truncated,
        ),
        (
            MAX_SESSION_CANDIDATES,
            MAX_ASSOCIATED_SESSIONS,
            false,
            true,
            0,
            true
        )
    );

    // 2. Endpoint candidate global budget.
    let active = FtpEnv::active(0);
    let ev_lim = u32::try_from(MAX_CONTROL_EVENTS).map_err(|_| "ev limit")?;
    let mut evs = Vec::with_capacity(MAX_CONTROL_EVENTS);
    for p in 1..=3 {
        evs.push(active.c2s(b"PORT 192,0,2,10,7,138\r\n", p)?);
    }
    for p in 4..=ev_lim {
        evs.push(active.c2s(b"RETR file.bin\r\n", p)?);
    }
    let rep = associate_data_sessions(&evs, &[]);
    let retained: usize = rep
        .transfers
        .iter()
        .map(|t| t.endpoint_candidates.len())
        .sum();
    let last = rep.transfers.last().ok_or("missing last")?;
    assert_eq!(
        (
            retained,
            rep.omitted_endpoint_candidates,
            rep.transfers.len(),
            last.status,
            last.truncated,
            rep.complete,
        ),
        (
            MAX_ENDPOINT_CANDIDATES,
            (MAX_CONTROL_EVENTS - 3) * 3 - MAX_ENDPOINT_CANDIDATES,
            MAX_CONTROL_EVENTS - 3,
            FtpAssociationStatus::UnresolvedLimit,
            true,
            false,
        )
    );
    Ok(())
}
