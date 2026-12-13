use std::{
    error::Error,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use l2_canary::{AgentKey, Canary, CanaryIdentity, MIN_KEY_LEN, RunId, SessionKey, encode};
use l2_onpath::{
    AddressFamily, AgentId, ArmReceipt, AssessmentPhase, AssessmentPlan, AssessmentSession,
    AssessmentStatus, BudgetTimebase, CanaryExpectation, CanaryWireEvidence, CheckKind,
    CleanupReceipt, ClockDomainId, ClockStamp, ControlledEndpoint, ControllerEvent, EvidenceOrigin,
    EvidenceSourceId, ExecutionQualification, ID_LEN, InterfaceBindingRequest, MacAddress,
    NeighborBinding, NeighborDisposition, NeighborTransitionReceipt, ObservationWindowReceipt,
    ObservationWindowTiming, OriginalBindingReceipt, PacketReference, PathExpectation,
    PlannedCanaryFrame, PrecheckReceipt, Stimulus, StimulusReceipt, TxCommitment, TxReceipt,
    TxTiming, catalog, descriptor,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const RUN: [u8; ID_LEN] = [0x31; ID_LEN];
const ISOLATED: ExecutionQualification = ExecutionQualification::IsolatedNamespace {
    backend: "l2-active-linux::arp_lab",
};
const LIVE: ExecutionQualification = ExecutionQualification::LiveQualified {
    backend: "l2-active-linux::live",
};

struct QualifiedFixture {
    plan: AssessmentPlan,
    stimulus: Stimulus,
    canary: Canary,
    key: SessionKey,
    wire: Vec<u8>,
    stim_commitment: TxCommitment,
    canary_commitment: TxCommitment,
}

fn iface(ifindex: u32) -> TestResult<InterfaceBindingRequest> {
    Ok(InterfaceBindingRequest::new(1, 2, ifindex, 1)?)
}

fn clock(domain: u8, ticks: u64) -> TestResult<ClockStamp> {
    Ok(ClockStamp::new(ClockDomainId::new([domain; 16])?, ticks)?)
}

fn packet_ref(source: u8, number: u64) -> TestResult<PacketReference> {
    Ok(PacketReference::new(
        EvidenceSourceId::from_bytes([source; 32]),
        number,
    )?)
}

fn ethernet_frame(ether_type: u16, payload: &[u8], marker: u8) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, marker]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 1, marker]);
    frame.extend_from_slice(&ether_type.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn endpoint_for_family(
    value: u8,
    family: AddressFamily,
    host: u8,
) -> TestResult<ControlledEndpoint> {
    let address = match family {
        AddressFamily::Ipv4 => IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)),
        AddressFamily::Ipv6 => {
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(host)))
        }
    };
    let binding = NeighborBinding::new(
        AgentId::new([value; ID_LEN])?,
        address,
        MacAddress::new([0x02, 0, 0, 0, 0, value])?,
    )?;
    Ok(ControlledEndpoint::new(
        binding,
        iface(u32::from(value) + 2)?,
    ))
}

fn cleanup_commitment(ep: ControlledEndpoint, sequence: u64) -> TestResult<TxCommitment> {
    let frame = ethernet_frame(0x0806, &sequence.to_be_bytes(), 0x60);
    Ok(TxCommitment::from_frame_claim(
        RUN,
        sequence,
        ep.interface(),
        &frame,
    )?)
}

fn build_fixture(check: CheckKind, family: AddressFamily) -> TestResult<QualifiedFixture> {
    let first = endpoint_for_family(1, family, 10)?;
    let second = endpoint_for_family(2, family, 20)?;
    let stimulus = Stimulus::new(1, check, first.id(), 1)?;
    let canary = Canary::new(
        CanaryIdentity::new(RunId::from_recorded(RUN)?, first.id(), second.id())?,
        2,
        [0x55; l2_canary::NONCE_LEN],
    )?;
    let key = SessionKey::derive(
        &AgentKey::new(first.id(), &[9; MIN_KEY_LEN])?,
        &canary.identity(),
    )?;
    let wire = encode(&canary, &key)?.to_vec();
    let stim_frame = ethernet_frame(0x0806, &1_u64.to_be_bytes(), 0x40);
    let stim_commitment = TxCommitment::from_frame_claim(RUN, 1, first.interface(), &stim_frame)?;
    let canary_frame = ethernet_frame(l2_canary::ETHER_TYPE, &wire, 0x50);
    let planned = PlannedCanaryFrame::from_canary(canary, &key, &canary_frame)?;
    let canary_commitment = TxCommitment::from_planned_frame(&planned, first.interface());

    let mut plan = AssessmentPlan::for_replay(RUN)?;
    plan.add_endpoint(first)?;
    plan.add_endpoint(second)?;
    plan.add_check(check)?;
    plan.add_stimulus(stimulus)?;
    plan.add_canary(CanaryExpectation::new(canary, PathExpectation::Blocked, 1)?)?;
    plan.add_commitment(stim_commitment)?;
    plan.add_commitment(canary_commitment)?;
    plan.add_cleanup_commitment(first.id(), first.family(), cleanup_commitment(first, 3)?)?;
    plan.add_cleanup_commitment(second.id(), second.family(), cleanup_commitment(second, 4)?)?;
    Ok(QualifiedFixture {
        plan,
        stimulus,
        canary,
        key,
        wire,
        stim_commitment,
        canary_commitment,
    })
}

fn run_lifecycle(
    fixture: &QualifiedFixture,
    qualification: ExecutionQualification,
    disposition: NeighborDisposition,
    canary_arrived: bool,
    restored: bool,
) -> TestResult<AssessmentSession> {
    let timebase = BudgetTimebase::new(ClockDomainId::new([0x77; 16])?, 1)?;
    let mut session = AssessmentSession::with_qualification(&fixture.plan, timebase, qualification);
    let first = *fixture.plan.endpoints().first().ok_or("missing first")?;
    let second = *fixture.plan.endpoints().get(1).ok_or("missing second")?;

    session.record_precheck(
        PrecheckReceipt::complete_for_endpoints(RUN, 2)?,
        clock(0x77, 1)?,
    )?;
    for (idx, ep) in [first, second].into_iter().enumerate() {
        let origin = EvidenceOrigin::Packet(packet_ref(0x22, u64::try_from(idx + 1)?)?);
        session.record_original_binding(
            OriginalBindingReceipt::new(RUN, ep.binding(), ep.interface(), origin)?,
            clock(0x77, 2)?,
        )?;
    }
    for ep in [first, second] {
        session.arm_endpoint(
            ArmReceipt::new(RUN, ep.id(), ep.family(), ep.interface())?,
            clock(0x77, 3)?,
        )?;
    }
    record_stimulus_and_transition(&mut session, fixture, first, disposition)?;
    record_canary_outcome(&mut session, fixture, first, second, canary_arrived)?;
    record_cleanups(&mut session, first, second, restored)?;
    Ok(session)
}

fn record_stimulus_and_transition(
    session: &mut AssessmentSession,
    fixture: &QualifiedFixture,
    first: ControlledEndpoint,
    disposition: NeighborDisposition,
) -> TestResult {
    let stim_tx = TxReceipt::new(
        RUN,
        1,
        first.interface(),
        fixture.stim_commitment.frame_hash(),
        TxTiming::new(clock(11, 15)?, ControllerEvent::new(RUN, 1, 13)?),
    )?;
    session.record_stimulus(
        StimulusReceipt::new(RUN, fixture.stimulus.id(), stim_tx, packet_ref(0xa1, 1)?)?,
        clock(0x77, 4)?,
    )?;
    let window = ObservationWindowReceipt::new(
        RUN,
        1,
        first.id(),
        first.interface(),
        ObservationWindowTiming::new(
            clock(22, 10)?,
            clock(22, 21)?,
            ControllerEvent::new(RUN, 1, 11)?,
            ControllerEvent::new(RUN, 1, 15)?,
            ControllerEvent::new(RUN, 1, 17)?,
        )?,
        0,
        true,
    )?;
    let mut transition = NeighborTransitionReceipt::new(
        RUN,
        fixture.stimulus.id(),
        first.family(),
        disposition,
        window,
    )?;
    if disposition.requires_changed_binding() {
        let changed = NeighborBinding::new(
            first.id(),
            first.binding().address(),
            MacAddress::new([0x02, 0, 0, 0, 0, 0xaa])?,
        )?;
        transition = transition.with_observed_binding(changed);
    }
    session.record_transition(transition, clock(0x77, 5)?)?;
    Ok(())
}

fn record_canary_outcome(
    session: &mut AssessmentSession,
    fixture: &QualifiedFixture,
    first: ControlledEndpoint,
    second: ControlledEndpoint,
    arrived: bool,
) -> TestResult {
    let canary_tx = TxReceipt::new(
        RUN,
        fixture.canary.sequence(),
        first.interface(),
        fixture.canary_commitment.frame_hash(),
        TxTiming::new(clock(11, 27)?, ControllerEvent::new(RUN, 2, 23)?),
    )?;
    let canary_window = ObservationWindowReceipt::new(
        RUN,
        fixture.canary.sequence(),
        second.id(),
        second.interface(),
        ObservationWindowTiming::new(
            clock(22, 25)?,
            clock(22, 30)?,
            ControllerEvent::new(RUN, 2, 21)?,
            ControllerEvent::new(RUN, 2, 25)?,
            ControllerEvent::new(RUN, 2, 27)?,
        )?,
        0,
        true,
    )?;
    if arrived {
        let evidence = CanaryWireEvidence::new(
            canary_tx,
            canary_window,
            second.interface(),
            clock(22, 27)?,
            packet_ref(0xb1, 1)?,
        );
        session.record_canary_wire(&fixture.wire, &fixture.key, evidence, clock(0x77, 6)?)?;
    } else {
        session.record_blocked_canary_wire(
            &fixture.wire,
            &fixture.key,
            canary_tx,
            canary_window,
            packet_ref(0xb1, 1)?,
            clock(0x77, 6)?,
        )?;
    }
    Ok(())
}

fn record_cleanups(
    session: &mut AssessmentSession,
    first: ControlledEndpoint,
    second: ControlledEndpoint,
    restored: bool,
) -> TestResult {
    for (idx, ep) in [first, second].into_iter().enumerate() {
        let seq = u64::try_from(idx + 3)?;
        let comm = cleanup_commitment(ep, seq)?;
        let tx = TxReceipt::new(
            RUN,
            seq,
            ep.interface(),
            comm.frame_hash(),
            TxTiming::new(
                clock(11, seq + 30)?,
                ControllerEvent::new(RUN, seq, seq * 10 + 1)?,
            ),
        )?;
        let observed = if restored {
            ep.binding()
        } else {
            NeighborBinding::new(
                ep.id(),
                ep.binding().address(),
                MacAddress::new([0x02, 0, 0, 0, 0, 0xee])?,
            )?
        };
        let receipt = CleanupReceipt::new(
            RUN,
            ep.interface(),
            observed,
            restored,
            tx,
            packet_ref(0xc1, u64::try_from(idx + 1)?)?,
        )?;
        session.record_cleanup(&receipt, clock(0x77, 50)?)?;
    }
    Ok(())
}

#[test]
fn qualification_matrix_and_descriptor_wiring() {
    let arp_wired = [
        CheckKind::ArpSpoofSusceptibility,
        CheckKind::GratuitousArp,
        CheckKind::GatewayConflict,
        CheckKind::HostConflict,
    ];
    let ndp_wired = [CheckKind::NdpSpoofSusceptibility, CheckKind::RaGuard];

    assert!(ExecutionQualification::ReplayOnly.is_replay_only());
    assert_eq!(ExecutionQualification::ReplayOnly.backend(), None);
    assert_eq!(ISOLATED.backend(), Some("l2-active-linux::arp_lab"));
    assert_eq!(LIVE.backend(), Some("l2-active-linux::live"));

    for item in catalog() {
        let kind = item.kind();
        assert!(item.physical_integration_gated());
        assert!(!ExecutionQualification::ReplayOnly.qualifies(kind));
        assert_eq!(ISOLATED.qualifies(kind), arp_wired.contains(&kind));
        let is_wired = arp_wired.contains(&kind) || ndp_wired.contains(&kind);
        assert_eq!(LIVE.qualifies(kind), is_wired);
        assert_eq!(item.has_wired_executor(), is_wired);
    }
    assert!(descriptor(CheckKind::ArpSpoofSusceptibility).has_wired_executor());
    assert!(!descriptor(CheckKind::Dai).has_wired_executor());
    assert!(!descriptor(CheckKind::PortSecurity).has_wired_executor());
}

#[test]
fn replay_only_stays_inconclusive_even_with_full_receipts() -> TestResult {
    let fixture = build_fixture(CheckKind::ArpSpoofSusceptibility, AddressFamily::Ipv4)?;
    let session = run_lifecycle(
        &fixture,
        ExecutionQualification::ReplayOnly,
        NeighborDisposition::ConflictAccepted,
        true,
        true,
    )?;
    assert_eq!(session.qualification(), ExecutionQualification::ReplayOnly);
    assert_eq!(session.phase(), AssessmentPhase::CleanupRecorded);
    let report = session.evaluate();
    let result = report.results().first().ok_or("missing check result")?;
    assert_eq!(result.status(), AssessmentStatus::Inconclusive);
    assert!(!result.defensible_evidence());
    assert!(
        result
            .limitations()
            .iter()
            .any(|text| text.contains("physical qualification"))
    );
    Ok(())
}

#[test]
fn isolated_namespace_reaches_vulnerable_and_protected_verdicts() -> TestResult {
    for check in [
        CheckKind::ArpSpoofSusceptibility,
        CheckKind::GratuitousArp,
        CheckKind::GatewayConflict,
        CheckKind::HostConflict,
    ] {
        let fixture = build_fixture(check, AddressFamily::Ipv4)?;

        let vulnerable = run_lifecycle(
            &fixture,
            ISOLATED,
            NeighborDisposition::ConflictAccepted,
            true,
            true,
        )?;
        assert_eq!(vulnerable.qualification(), ISOLATED);
        let vuln_report = vulnerable.evaluate();
        let vuln = vuln_report.results().first().ok_or("missing vuln result")?;
        assert_eq!(vuln.status(), AssessmentStatus::Vulnerable);
        assert!(vuln.defensible_evidence());
        assert_eq!(vuln.limitations(), Vec::<String>::new());

        let protected = run_lifecycle(
            &fixture,
            ISOLATED,
            NeighborDisposition::ConflictRejected,
            false,
            true,
        )?;
        let prot_report = protected.evaluate();
        let prot = prot_report.results().first().ok_or("missing prot result")?;
        assert_eq!(prot.status(), AssessmentStatus::Protected);
        assert!(prot.defensible_evidence());
        assert_eq!(prot.limitations(), Vec::<String>::new());
    }
    Ok(())
}

#[test]
fn qualified_session_stays_inconclusive_when_cleanup_incomplete_or_unwired() -> TestResult {
    let fixture = build_fixture(CheckKind::ArpSpoofSusceptibility, AddressFamily::Ipv4)?;
    let unrestored = run_lifecycle(
        &fixture,
        ISOLATED,
        NeighborDisposition::ConflictAccepted,
        true,
        false,
    )?;
    let unrestored_report = unrestored.evaluate();
    let unrestored_check = unrestored_report
        .results()
        .first()
        .ok_or("missing result")?;
    assert_eq!(unrestored_check.status(), AssessmentStatus::Inconclusive);
    assert!(!unrestored_check.defensible_evidence());
    assert!(
        unrestored_check
            .limitations()
            .iter()
            .any(|text| text.contains("not restored"))
    );

    let unwired = build_fixture(CheckKind::Dai, AddressFamily::Ipv4)?;
    let dai_session = run_lifecycle(
        &unwired,
        ISOLATED,
        NeighborDisposition::ConflictRejected,
        false,
        true,
    )?;
    let dai_report = dai_session.evaluate();
    let dai_check = dai_report.results().first().ok_or("missing dai result")?;
    assert_eq!(dai_check.status(), AssessmentStatus::Inconclusive);
    assert!(!dai_check.defensible_evidence());
    assert!(
        dai_check
            .limitations()
            .iter()
            .any(|text| text.contains("physical qualification"))
    );

    let ndp = build_fixture(CheckKind::RaGuard, AddressFamily::Ipv6)?;
    let ndp_isolated = run_lifecycle(
        &ndp,
        ISOLATED,
        NeighborDisposition::RouterAdvertisementRejected,
        false,
        true,
    )?;
    let ndp_iso_check = ndp_isolated
        .evaluate()
        .results()
        .first()
        .ok_or("missing ndp isolated")?
        .clone();
    assert_eq!(ndp_iso_check.status(), AssessmentStatus::Inconclusive);

    let ndp_live = run_lifecycle(
        &ndp,
        LIVE,
        NeighborDisposition::RouterAdvertisementRejected,
        false,
        true,
    )?;
    let ndp_live_report = ndp_live.evaluate();
    let ndp_live_check = ndp_live_report
        .results()
        .first()
        .ok_or("missing ndp live")?;
    assert_eq!(ndp_live_check.status(), AssessmentStatus::Protected);
    assert!(ndp_live_check.defensible_evidence());
    Ok(())
}
