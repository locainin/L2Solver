#[path = "../reconstruction/ipv4.rs"]
mod ipv4;
#[path = "../reconstruction/tcp.rs"]
mod tcp;

use l2_capture::CapturedFrame;
use l2_workbench::{
    protocol::{
        self, BoundaryCandidate, BoundaryStatus, ByteRange, FramingKind, FramingValidationBasis,
        ProtocolError, ProtocolLimits, ReconstructedFramingInputOmissionReason,
        ReconstructedFramingReport, ReconstructedFramingRun,
    },
    reconstruction::{Limits, ReconstructionReport, Reconstructor},
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SOURCE_ID: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn discover<'a>(
    source: &str,
    recon: &'a ReconstructionReport,
    limits: ProtocolLimits,
) -> TestResult<ReconstructedFramingReport<'a>> {
    Ok(protocol::discover_reconstructed_framing_with_limits(
        source, recon, limits,
    )?)
}

fn find_run_candidate<'a>(
    report: &'a ReconstructedFramingReport<'_>,
    sample: u64,
    kind: &FramingKind,
) -> TestResult<&'a BoundaryCandidate> {
    report
        .framing_for_run(sample)
        .ok_or("missing framing run")?
        .boundaries
        .candidates
        .iter()
        .find(|c| c.kind == *kind)
        .ok_or("missing candidate")
        .map_err(Into::into)
}

fn assert_partial(recon: &ReconstructionReport) -> TestResult {
    assert!(discover(SOURCE_ID, recon, ProtocolLimits::default())?.is_partial());
    Ok(())
}

fn complete_frames() -> TestResult<Vec<CapturedFrame>> {
    Ok(vec![
        tcp::tcp(false, 100, 0x02, b"")?,
        tcp::tcp(false, 101, 0x18, b"one\ntwo\n")?,
        tcp::tcp_ports(false, (40_001, 9_000), 100, 0x02, b"")?,
        tcp::tcp_ports(false, (40_001, 9_000), 101, 0x18, b"red\nfox\n")?,
    ])
}

fn consecutive_reconstructor(frames: &[CapturedFrame]) -> TestResult<Reconstructor> {
    let mut recon = Reconstructor::new();
    for (idx, frame) in frames.iter().enumerate() {
        recon.observe(u32::try_from(idx + 1)?, frame)?;
    }
    Ok(recon)
}

fn consecutive_reconstruction(frames: &[CapturedFrame]) -> TestResult<ReconstructionReport> {
    Ok(consecutive_reconstructor(frames)?
        .finish_for_source(SOURCE_ID, u64::try_from(frames.len())?)?)
}

fn reconstruction(payloads: &[&[u8]]) -> TestResult<ReconstructionReport> {
    let mut recon = Reconstructor::new();
    for (idx, payload) in payloads.iter().enumerate() {
        let idx = u16::try_from(idx)?;
        let pkt = u32::from(idx) * 2 + 1;
        let port = 40_000_u16.checked_add(idx).ok_or("test port overflow")?;
        let syn = if idx == 0 {
            tcp::tcp(false, 100, 0x02, b"")?
        } else {
            tcp::tcp_ports(false, (port, 9_000), 100, 0x02, b"")?
        };
        recon.observe_selected(pkt, &syn)?;
        recon.observe_selected(
            pkt + 1,
            &tcp::tcp_ports(false, (port, 9_000), 101, 0x18, payload)?,
        )?;
    }
    Ok(recon.finish()?)
}

#[test]
fn reconstructed_framing_holdout_and_fixed_size_discovery_only() -> TestResult {
    // 1. Delimiter holdout succeeds
    let dl_cap = reconstruction(&[b"one\ntwo\n", b"red\nfox\n"])?;
    let dl_rep = discover("sha256:source", &dl_cap, ProtocolLimits::default())?;
    let dl_boot = dl_rep.bootstrap.as_ref().ok_or("delimiter bootstrap")?;
    let dl_kind = FramingKind::Delimiter { byte: b'\n' };
    assert!(dl_boot.hypotheses.contains(&dl_kind));
    assert_eq!(
        dl_boot.validation_basis,
        FramingValidationBasis::HeldOutRuns
    );
    let sample = *dl_boot.holdout_samples.first().ok_or("holdout sample")?;
    let cand = find_run_candidate(&dl_rep, sample, &dl_kind)?;
    assert_eq!(
        (cand.status, cand.frame_count),
        (BoundaryStatus::Complete, 2)
    );

    // 2. Length-prefix contradiction on holdout
    let lp_cap = reconstruction(&[b"\x04one\x04two", b"\0xyz\0abc"])?;
    let lp_rep = discover("sha256:source", &lp_cap, ProtocolLimits::default())?;
    let lp_boot = lp_rep.bootstrap.as_ref().ok_or("prefix bootstrap")?;
    let lp_kind = FramingKind::LengthPrefix {
        offset: 0,
        width: 1,
        byte_order: protocol::ByteOrder::BigEndian,
        meaning: protocol::LengthMeaning::WholeMessage,
    };
    assert!(lp_boot.hypotheses.contains(&lp_kind));
    let sample = *lp_boot.holdout_samples.first().ok_or("lp holdout")?;
    assert_eq!(
        find_run_candidate(&lp_rep, sample, &lp_kind)?.status,
        BoundaryStatus::InvalidCandidate
    );

    // 3. Unstructured single run marks fixed-size as discovery-only and partial
    let unstructured = [
        0x02, 0xd7, 0x31, 0x95, 0xa8, 0x4c, 0xef, 0x60, 0xbb, 0x13, 0x72, 0x0e, 0xdc, 0x49, 0x86,
        0xf1,
    ];
    let fx_cap = reconstruction(&[&unstructured])?;
    let fx_rep = discover("sha256:source", &fx_cap, ProtocolLimits::default())?;
    let fx_boot = fx_rep.bootstrap.as_ref().ok_or("fixed bootstrap")?;
    let fx_kind = FramingKind::FixedSize { bytes: 4 };
    assert!(fx_boot.hypotheses.contains(&fx_kind));
    assert_eq!(
        fx_boot.validation_basis,
        FramingValidationBasis::DiscoveryOnly
    );
    let sample = *fx_boot.discovery_samples.first().ok_or("fx discovery")?;
    let cand = find_run_candidate(&fx_rep, sample, &fx_kind)?;
    assert_eq!(
        (cand.status, cand.frame_count),
        (BoundaryStatus::Complete, 4)
    );
    assert!(fx_rep.is_partial());
    Ok(())
}

fn assert_mapped_origin_offsets(run: &ReconstructedFramingRun<'_>) -> TestResult {
    let source = run.map_range(ByteRange { start: 1, end: 3 })?;
    assert_eq!(source.stream_range, ByteRange { start: 1, end: 3 });
    let [o0, o1] = source.origins.as_slice() else {
        return Err("expected two mapped source origins".into());
    };
    assert_eq!((o0.packet, o0.offset, o0.length), (2, 1, 1));
    assert_eq!((o1.packet, o1.offset, o1.length), (3, 2, 1));
    for mapped in &source.origins {
        let orig = run
            .origins
            .iter()
            .find(|o| o.packet == mapped.packet)
            .ok_or("source mapping has no original stream origin")?;
        let expected_fo = orig
            .frame_offset
            .checked_add(mapped.offset - orig.offset)
            .ok_or("mapped frame offset overflow")?;
        assert_eq!(mapped.frame_offset, expected_fo);
    }
    Ok(())
}

#[test]
fn gap_facts_origins_budgets_and_determinism() -> TestResult {
    let mut recon = Reconstructor::new();
    for (pkt, seq, flags, body) in [
        (1, 100, 0x02, b"".as_slice()),
        (2, 101, 0x18, b"a|"),
        (3, 103, 0x18, b"b|"),
        (4, 107, 0x18, b"c|"),
        (5, 109, 0x18, b"d|"),
    ] {
        recon.observe_selected(
            pkt,
            &tcp::tcp_ports(false, (40_000, 9_000), seq, flags, body)?,
        )?;
    }
    let gap_cap = recon.finish()?;
    let gap_rep = discover("sha256:source", &gap_cap, ProtocolLimits::default())?;
    let [r0, r1] = gap_rep.runs.as_slice() else {
        return Err("expected two reconstructed byte runs".into());
    };
    assert_eq!((r0.stream_offset, r1.stream_offset), (0, 6));
    let coverage = gap_rep
        .streams
        .get(r0.stream_index)
        .ok_or("missing stream")?
        .stream
        .coverage
        .as_ref()
        .ok_or("missing coverage")?;
    assert_eq!(coverage.missing_bytes, 2);
    assert!(coverage.spans.iter().any(|s| {
        s.offset == 4 && s.length == 2 && s.status == l2_workbench::tcp_range::SpanStatus::Gap
    }));
    assert_mapped_origin_offsets(r0)?;
    assert_eq!(
        gap_rep.bootstrap.as_ref().ok_or("boot")?.validation_basis,
        FramingValidationBasis::DiscoveryOnly
    );

    // Budget omissions are explicit
    let two = reconstruction(&[b"one\ntwo\n", b"red\nfox\n"])?;
    let budgeted = discover(
        "sha256:source",
        &two,
        ProtocolLimits {
            max_samples: 1,
            max_candidates: 1,
            ..ProtocolLimits::default()
        },
    )?;
    let boot = budgeted.bootstrap.as_ref().ok_or("budgeted bootstrap")?;
    assert_eq!(
        (budgeted.runs.len(), budgeted.input_omissions.sample_limit),
        (1, 1)
    );
    assert_eq!(
        budgeted.input_omissions.examples.first().map(|e| e.reason),
        Some(ReconstructedFramingInputOmissionReason::SampleLimit)
    );
    assert!(boot.omitted_candidates > 0 && !boot.search_exhaustive_within_plan);
    assert!(boot.report_details_complete && budgeted.is_partial());

    // Deterministic run order
    let three = reconstruction(&[b"one\ntwo\n", b"red\nfox\n", b"sun\nday\n"])?;
    let a = discover("sha256:source", &three, ProtocolLimits::default())?;
    let b = discover("sha256:source", &three, ProtocolLimits::default())?;
    let (ba, bb) = (
        a.bootstrap.as_ref().ok_or("a")?,
        b.bootstrap.as_ref().ok_or("b")?,
    );
    assert_eq!(
        a.runs.iter().map(|r| r.sample).collect::<Vec<_>>(),
        b.runs.iter().map(|r| r.sample).collect::<Vec<_>>()
    );
    assert_eq!(
        (&ba.hypotheses, &ba.discovery_samples, &ba.holdout_samples),
        (&bb.hypotheses, &bb.discovery_samples, &bb.holdout_samples)
    );
    Ok(())
}

#[test]
fn source_identity_binding_and_completeness_rules() -> TestResult {
    let base = complete_frames()?;
    let complete = consecutive_reconstruction(&base)?;
    assert!(!discover(SOURCE_ID, &complete, ProtocolLimits::default())?.is_partial());

    // Non-transport ICMP frame stays complete
    let mut with_icmp = base.clone();
    with_icmp.push(ipv4::ipv4(0, 1, false, &[8, 0, 0, 0])?);
    let icmp_recon = consecutive_reconstruction(&with_icmp)?;
    assert!(icmp_recon.complete && icmp_recon.unsupported_frames == 0);
    assert!(!discover(SOURCE_ID, &icmp_recon, ProtocolLimits::default())?.is_partial());

    // Unbound records report partial and carry supplied source
    let unbound = consecutive_reconstructor(&base)?.finish()?;
    assert!(unbound.complete && unbound.source_records.is_none());
    let unbound_rep = discover("unbound-source", &unbound, ProtocolLimits::default())?;
    assert!(unbound_rep.is_partial() && !unbound_rep.streams.is_empty());
    assert!(
        unbound_rep
            .streams
            .iter()
            .all(|s| s.context.source == "unbound-source")
    );

    // Mismatched source identity is rejected
    let other = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    assert!(matches!(
        protocol::discover_reconstructed_framing_with_limits(
            other,
            &complete,
            ProtocolLimits::default()
        ),
        Err(ProtocolError::InvalidSourceIdentity)
    ));
    Ok(())
}

#[test]
fn partial_suffix_tunnel_fragment_and_unsupported_frame_conditions() -> TestResult {
    let base = complete_frames()?;

    // Unprocessed suffix
    let suffix = consecutive_reconstructor(&base)?.finish_for_source(SOURCE_ID, 5)?;
    assert!(suffix.complete && suffix.frames == 4 && suffix.source_records == Some(5));
    assert_partial(&suffix)?;

    // Consecutive suffix starting at record 2
    let mut at_two = Reconstructor::with_limits_at(Limits::default(), 2)?;
    for (idx, frame) in base.iter().enumerate() {
        at_two.observe(u32::try_from(idx + 2)?, frame)?;
    }
    let shifted = at_two.finish_for_source(SOURCE_ID, 5)?;
    assert!(shifted.complete);
    assert_partial(&shifted)?;

    // Opaque tunnel & truncated TCP unsupported frame
    let truncated_pkt = tcp::tcp(false, 101, 0x18, b"hidden")?;
    let truncated = CapturedFrame::new(
        truncated_pkt
            .bytes()
            .get(..35)
            .ok_or("tcp prefix")?
            .to_vec(),
        truncated_pkt.metadata().clone(),
    )?;
    for extra in [ipv4::ipv4(0, 4, false, &[0x45, 0, 0, 20])?, truncated] {
        let mut frames = base.clone();
        frames.push(extra);
        let recon = consecutive_reconstruction(&frames)?;
        assert!(recon.complete && recon.unsupported_frames == 1);
        assert_partial(&recon)?;
    }

    // Ambiguous fragment identity
    let mut amb_frag = base.clone();
    amb_frag.push(ipv4::ipv4(
        0x2000,
        17,
        false,
        &[0x9c, 0x40, 0, 53, 0, 16, 0, 0],
    )?);
    amb_frag.push(ipv4::ipv4(1, 17, false, b"abcdefgh")?);
    let recon = consecutive_reconstruction(&amb_frag)?;
    let dg = recon
        .datagrams
        .first()
        .ok_or("missing fragment candidate")?;
    assert!(dg.complete && dg.identity_ambiguous);
    assert_partial(&recon)?;

    // Incomplete fragment
    let mut inc_frag = base;
    inc_frag.push(ipv4::ipv4(0x2000, 6, false, &[0; 24])?);
    let recon = consecutive_reconstruction(&inc_frag)?;
    assert!(recon.complete && recon.datagrams.iter().any(|d| !d.complete));
    assert_partial(&recon)
}

#[test]
fn partial_tcp_gap_conflict_and_ambiguity_conditions() -> TestResult {
    let base = complete_frames()?;

    // Sequence gap
    let gapped = consecutive_reconstruction(&[
        tcp::tcp(false, 100, 0x02, b"")?,
        tcp::tcp(false, 101, 0x18, b"one\n")?,
        tcp::tcp(false, 107, 0x18, b"two\n")?,
        tcp::tcp_ports(false, (40_001, 9_000), 100, 0x02, b"")?,
        tcp::tcp_ports(false, (40_001, 9_000), 101, 0x18, b"red\nfox\n")?,
    ])?;
    assert!(gapped.complete);
    assert!(
        gapped
            .sessions
            .iter()
            .flat_map(|s| &s.directions)
            .filter_map(|d| d.coverage.as_ref())
            .any(|c| c.missing_bytes == 2)
    );
    assert_partial(&gapped)?;

    // Conflict
    let mut conflict = base.clone();
    conflict.push(tcp::tcp(false, 101, 0x18, b"oXe\ntwo\n")?);
    let recon = consecutive_reconstruction(&conflict)?;
    assert!(recon.complete);
    assert!(
        recon
            .sessions
            .iter()
            .flat_map(|s| &s.directions)
            .filter_map(|d| d.coverage.as_ref())
            .any(|c| c.conflicting_bytes > 0)
    );
    assert_partial(&recon)?;

    // Sequence ambiguity
    let mut seq_amb = base.clone();
    seq_amb.push(tcp::tcp(false, 0x8000_0065, 0x18, b"outside")?);
    let recon = consecutive_reconstruction(&seq_amb)?;
    assert!(recon.complete);
    assert!(
        recon
            .sessions
            .iter()
            .flat_map(|s| &s.directions)
            .any(|d| d.sequence_ambiguous)
    );
    assert_partial(&recon)?;

    // Generation ambiguity
    let mut gen_amb = base.clone();
    gen_amb.push(tcp::tcp(false, 200, 0x02, b"")?);
    gen_amb.push(tcp::tcp(false, 201, 0x18, b"new\n")?);
    let recon = consecutive_reconstruction(&gen_amb)?;
    assert!(recon.complete && recon.sessions.iter().any(|s| s.generation_ambiguous));
    assert_partial(&recon)?;

    // Unknown direction start
    let mut unk_dir = base;
    unk_dir.push(tcp::tcp(true, 900, 0x18, b"reply\n")?);
    let recon = consecutive_reconstruction(&unk_dir)?;
    assert!(recon.complete && recon.sessions.iter().all(|s| !s.generation_ambiguous));
    assert!(
        recon
            .sessions
            .iter()
            .flat_map(|s| &s.directions)
            .any(|d| !d.start_known && !d.packets.is_empty())
    );
    assert_partial(&recon)
}
