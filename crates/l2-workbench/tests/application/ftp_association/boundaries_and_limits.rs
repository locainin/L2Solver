use super::helpers::{
    ACTIVE_CLIENT, ACTIVE_SERVER, FtpEnv, PASSIVE_CLIENT, PASSIVE_SERVER, UNKNOWN_START, first_ep,
    first_sess, first_transfer,
};
use l2_workbench::application::{
    ByteRange, ParseStatus,
    ftp::association::{
        FtpAssociationStatus, FtpControlEvent, MAX_ASSOCIATED_SESSIONS, MAX_CONTROL_EVENTS,
        MAX_ENDPOINT_CANDIDATES, MAX_SESSION_CANDIDATES, associate_data_sessions,
    },
};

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
