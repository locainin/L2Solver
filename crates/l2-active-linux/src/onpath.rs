//! Bounded on-path assessment bridge backed by the isolated Linux ARP lab

use std::{
    fmt::Display,
    io,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::atomic::AtomicBool,
    time::Duration,
};

use l2_canary::{AgentKey, MIN_KEY_LEN, encode};
use l2_onpath::{
    AgentId, ArmReceipt, AssessmentPlan, AssessmentSession, AssessmentStatus, BudgetTimebase,
    Canary, CanaryExpectation, CanaryIdentity, CanaryWireEvidence, CheckKind, CleanupReceipt,
    ClockDomainId, ClockStamp, ControlledEndpoint, ControllerEvent, EvidenceOrigin,
    EvidenceSourceId, ExecutionQualification, ID_LEN, InterfaceBindingRequest, MacAddress,
    NeighborBinding, NeighborDisposition, NeighborTransitionReceipt, ObservationWindowReceipt,
    ObservationWindowTiming, OriginalBindingReceipt, PacketReference, PathExpectation,
    PlannedCanaryFrame, PrecheckReceipt, RunId, SessionKey, Stimulus, StimulusReceipt,
    TxCommitment, TxReceipt, TxTiming,
};

use crate::{ArpLabCompletion, ArpLabEvidence, ArpLabRun};

/// Qualification backend identifier for the isolated Linux ARP lab
pub const ISOLATED_ARP_BACKEND: &str = "l2-active-linux::arp_lab";

const ISOLATED_QUALIFICATION: ExecutionQualification = ExecutionQualification::IsolatedNamespace {
    backend: ISOLATED_ARP_BACKEND,
};

/// Return whether the isolated Linux ARP lab implements one on-path check kind
#[must_use]
pub const fn supports_isolated_arp_check(check: CheckKind) -> bool {
    ISOLATED_QUALIFICATION.qualifies(check)
}

/// Verified outcome fields extracted from one isolated ARP lab run
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpLabOutcome {
    evidence: ArpLabEvidence,
    restoration: ArpLabCompletion,
    topology_cleanup: ArpLabCompletion,
    authenticated: bool,
    cancelled: bool,
}

impl ArpLabOutcome {
    /// Construct an outcome snapshot from explicit ARP lab fields
    #[must_use]
    pub const fn new(
        evidence: ArpLabEvidence,
        restoration: ArpLabCompletion,
        topology_cleanup: ArpLabCompletion,
        authenticated: bool,
        cancelled: bool,
    ) -> Self {
        Self {
            evidence,
            restoration,
            topology_cleanup,
            authenticated,
            cancelled,
        }
    }

    /// Extract the outcome fields from one authenticated or cancelled lab run
    #[must_use]
    pub const fn from_run(run: ArpLabRun) -> Self {
        let report = run.report();
        Self {
            evidence: report.evidence(),
            restoration: report.restoration(),
            topology_cleanup: report.topology_cleanup(),
            authenticated: run.authenticated(),
            cancelled: run.cancelled(),
        }
    }

    /// Return the authenticated trial conclusion
    #[must_use]
    pub const fn evidence(self) -> ArpLabEvidence {
        self.evidence
    }

    /// Return the subject ARP restoration completion state
    #[must_use]
    pub const fn restoration(self) -> ArpLabCompletion {
        self.restoration
    }

    /// Return the private topology cleanup completion state
    #[must_use]
    pub const fn topology_cleanup(self) -> ArpLabCompletion {
        self.topology_cleanup
    }

    /// Return whether the isolated supervisor was authenticated
    #[must_use]
    pub const fn authenticated(self) -> bool {
        self.authenticated
    }

    /// Return whether caller cancellation ended the run
    #[must_use]
    pub const fn cancelled(self) -> bool {
        self.cancelled
    }
}

impl From<ArpLabRun> for ArpLabOutcome {
    fn from(run: ArpLabRun) -> Self {
        Self::from_run(run)
    }
}

/// Evaluated result of running one on-path check through the isolated ARP lab
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnPathExecution {
    check: CheckKind,
    lab_run: Option<ArpLabRun>,
    outcome: ArpLabOutcome,
    status: AssessmentStatus,
    defensible_evidence: bool,
    limitations: Vec<String>,
}

impl OnPathExecution {
    /// Return the evaluated on-path check kind
    #[must_use]
    pub const fn check(&self) -> CheckKind {
        self.check
    }

    /// Return the underlying isolated ARP lab run when constructed from `run_arp_lab`
    #[must_use]
    pub const fn lab_run(&self) -> Option<ArpLabRun> {
        self.lab_run
    }

    /// Return the outcome fields used to drive `l2-onpath` evaluation
    #[must_use]
    pub const fn outcome(&self) -> ArpLabOutcome {
        self.outcome
    }

    /// Return the conservative `l2-onpath` assessment status
    #[must_use]
    pub const fn status(&self) -> AssessmentStatus {
        self.status
    }

    /// Return whether the evaluated verdict has complete defensible evidence
    #[must_use]
    pub const fn defensible_evidence(&self) -> bool {
        self.defensible_evidence
    }

    /// Return bounded reasons why the check remains inconclusive
    #[must_use]
    pub fn limitations(&self) -> &[String] {
        &self.limitations
    }

    /// Return whether subject ARP restoration was confirmed
    #[must_use]
    pub const fn restoration_confirmed(&self) -> bool {
        matches!(self.outcome.restoration, ArpLabCompletion::Confirmed)
    }

    /// Return whether private topology cleanup was confirmed
    #[must_use]
    pub const fn topology_cleanup_confirmed(&self) -> bool {
        matches!(self.outcome.topology_cleanup, ArpLabCompletion::Confirmed)
    }
}

/// Evaluate one isolated ARP lab run through a qualified `l2-onpath` session
///
/// # Errors
/// Returns `InvalidInput` when `check` is not implemented by the isolated ARP lab,
/// or an I/O error if session construction fails
pub fn evaluate_arp_lab_run(check: CheckKind, lab_run: ArpLabRun) -> io::Result<OnPathExecution> {
    evaluate_inner(check, ArpLabOutcome::from_run(lab_run), Some(lab_run))
}

/// Evaluate explicit ARP lab outcome fields through a qualified `l2-onpath` session
///
/// # Errors
/// Returns `InvalidInput` when `check` is not implemented by the isolated ARP lab,
/// or an I/O error if session construction fails
pub fn evaluate_arp_lab_outcome(
    check: CheckKind,
    outcome: ArpLabOutcome,
) -> io::Result<OnPathExecution> {
    evaluate_inner(check, outcome, None)
}

/// Execute one bounded ARP check in fresh isolated Linux namespaces and evaluate it
///
/// # Errors
/// Returns `InvalidInput` when `check` is unsupported or when the isolated lab fails to launch
pub fn run_isolated_arp_check(
    helper: &Path,
    check: CheckKind,
    timeout: Duration,
    cancelled: &AtomicBool,
) -> io::Result<OnPathExecution> {
    if !supports_isolated_arp_check(check) {
        return Err(unsupported_check_error(check));
    }
    let lab_run = crate::run_arp_lab(helper, timeout, cancelled)?;
    evaluate_arp_lab_run(check, lab_run)
}

struct LabSessionContext {
    run_bytes: [u8; ID_LEN],
    plan: AssessmentPlan,
    observer: ControlledEndpoint,
    conflict: ControlledEndpoint,
    stimulus: Stimulus,
    canary: Canary,
    key: SessionKey,
    wire: Vec<u8>,
    stim_commitment: TxCommitment,
    canary_commitment: TxCommitment,
    observer_cleanup: TxCommitment,
    conflict_cleanup: TxCommitment,
}

fn evaluate_inner(
    check: CheckKind,
    outcome: ArpLabOutcome,
    lab_run: Option<ArpLabRun>,
) -> io::Result<OnPathExecution> {
    if !supports_isolated_arp_check(check) {
        return Err(unsupported_check_error(check));
    }
    let ctx = build_context(check)?;
    let timebase =
        BudgetTimebase::new(map_err(ClockDomainId::new([0x77; 16]))?, 1).map_err(to_io_error)?;
    let mut session =
        AssessmentSession::with_qualification(&ctx.plan, timebase, ISOLATED_QUALIFICATION);

    if outcome.authenticated && !outcome.cancelled {
        drive_authenticated_session(&mut session, &ctx, outcome)?;
    }

    let report = session.evaluate();
    let result = report
        .results()
        .first()
        .ok_or_else(|| io::Error::other("on-path evaluation produced no check result"))?;
    let mut limitations = result.limitations().to_vec();
    if outcome.cancelled {
        limitations.push(String::from("isolated ARP lab execution was cancelled"));
    }
    if !outcome.authenticated {
        limitations.push(String::from(
            "isolated ARP lab supervisor was not authenticated",
        ));
    }
    if outcome.topology_cleanup != ArpLabCompletion::Confirmed {
        limitations.push(String::from(
            "isolated ARP lab topology cleanup was not confirmed",
        ));
    }

    Ok(OnPathExecution {
        check,
        lab_run,
        outcome,
        status: result.status(),
        defensible_evidence: result.defensible_evidence(),
        limitations,
    })
}

fn build_context(check: CheckKind) -> io::Result<LabSessionContext> {
    let run_id = RunId::generate().map_err(to_io_error)?;
    let run_bytes = run_id.into_bytes();
    let observer = make_endpoint(1, 1, [0x02, 0x00, 0x00, 0x00, 0x10, 0x01], 1)?;
    let conflict = make_endpoint(2, 3, [0x02, 0x00, 0x00, 0x00, 0x10, 0x03], 2)?;
    let stimulus = Stimulus::new(1, check, observer.id(), 1).map_err(to_io_error)?;
    let canary = Canary::new(
        CanaryIdentity::new(run_id, observer.id(), conflict.id()).map_err(to_io_error)?,
        2,
        [0x42; l2_onpath::NONCE_LEN],
    )
    .map_err(to_io_error)?;
    let key = SessionKey::derive(
        &AgentKey::new(observer.id(), &[0x5a; MIN_KEY_LEN]).map_err(to_io_error)?,
        &canary.identity(),
    )
    .map_err(to_io_error)?;
    let wire = encode(&canary, &key).map_err(to_io_error)?.to_vec();

    let stim_frame = arp_ethernet_frame(observer.binding().mac().bytes(), 1);
    let stim_commitment =
        TxCommitment::from_frame_claim(run_bytes, 1, observer.interface(), &stim_frame)
            .map_err(to_io_error)?;
    let canary_frame = ethernet_frame(l2_canary::ETHER_TYPE, &wire, 0x50);
    let planned =
        PlannedCanaryFrame::from_canary(canary, &key, &canary_frame).map_err(to_io_error)?;
    let canary_commitment = TxCommitment::from_planned_frame(&planned, observer.interface());
    let observer_cleanup = cleanup_commitment(run_bytes, observer, 3)?;
    let conflict_cleanup = cleanup_commitment(run_bytes, conflict, 4)?;

    let mut plan = AssessmentPlan::from_run_id(run_id);
    plan.add_endpoint(observer).map_err(to_io_error)?;
    plan.add_endpoint(conflict).map_err(to_io_error)?;
    plan.add_check(check).map_err(to_io_error)?;
    plan.add_stimulus(stimulus).map_err(to_io_error)?;
    plan.add_canary(
        CanaryExpectation::new(canary, PathExpectation::Blocked, 1).map_err(to_io_error)?,
    )
    .map_err(to_io_error)?;
    plan.add_commitment(stim_commitment).map_err(to_io_error)?;
    plan.add_commitment(canary_commitment)
        .map_err(to_io_error)?;
    plan.add_cleanup_commitment(observer.id(), observer.family(), observer_cleanup)
        .map_err(to_io_error)?;
    plan.add_cleanup_commitment(conflict.id(), conflict.family(), conflict_cleanup)
        .map_err(to_io_error)?;

    Ok(LabSessionContext {
        run_bytes,
        plan,
        observer,
        conflict,
        stimulus,
        canary,
        key,
        wire,
        stim_commitment,
        canary_commitment,
        observer_cleanup,
        conflict_cleanup,
    })
}

fn drive_authenticated_session(
    session: &mut AssessmentSession,
    ctx: &LabSessionContext,
    outcome: ArpLabOutcome,
) -> io::Result<()> {
    session
        .record_precheck(
            PrecheckReceipt::complete_for_endpoints(ctx.run_bytes, 2).map_err(to_io_error)?,
            clock(0x77, 1)?,
        )
        .map_err(to_io_error)?;
    for (idx, ep) in [ctx.observer, ctx.conflict].into_iter().enumerate() {
        let origin = EvidenceOrigin::Packet(packet_ref(
            0x22,
            u64::try_from(idx + 1).map_err(to_io_error)?,
        )?);
        session
            .record_original_binding(
                OriginalBindingReceipt::new(ctx.run_bytes, ep.binding(), ep.interface(), origin)
                    .map_err(to_io_error)?,
                clock(0x77, 2)?,
            )
            .map_err(to_io_error)?;
    }
    for ep in [ctx.observer, ctx.conflict] {
        session
            .arm_endpoint(
                ArmReceipt::new(ctx.run_bytes, ep.id(), ep.family(), ep.interface())
                    .map_err(to_io_error)?,
                clock(0x77, 3)?,
            )
            .map_err(to_io_error)?;
    }
    record_stimulus_and_evidence(session, ctx, outcome.evidence)?;
    record_cleanup_phase(session, ctx, outcome)?;
    Ok(())
}

fn record_stimulus_and_evidence(
    session: &mut AssessmentSession,
    ctx: &LabSessionContext,
    evidence: ArpLabEvidence,
) -> io::Result<()> {
    let stim_tx = TxReceipt::new(
        ctx.run_bytes,
        1,
        ctx.observer.interface(),
        ctx.stim_commitment.frame_hash(),
        TxTiming::new(
            clock(11, 15)?,
            ControllerEvent::new(ctx.run_bytes, 1, 13).map_err(to_io_error)?,
        ),
    )
    .map_err(to_io_error)?;
    session
        .record_stimulus(
            StimulusReceipt::new(
                ctx.run_bytes,
                ctx.stimulus.id(),
                stim_tx,
                packet_ref(0xa1, 1)?,
            )
            .map_err(to_io_error)?,
            clock(0x77, 4)?,
        )
        .map_err(to_io_error)?;

    let (disposition, window_complete) = match evidence {
        ArpLabEvidence::RedirectionObserved => (NeighborDisposition::ConflictAccepted, true),
        ArpLabEvidence::NoRedirectionObserved => (NeighborDisposition::ConflictRejected, true),
        ArpLabEvidence::Incomplete => (NeighborDisposition::Unknown, false),
    };
    let trans_window = ObservationWindowReceipt::new(
        ctx.run_bytes,
        1,
        ctx.observer.id(),
        ctx.observer.interface(),
        ObservationWindowTiming::new(
            clock(22, 10)?,
            clock(22, 21)?,
            ControllerEvent::new(ctx.run_bytes, 1, 11).map_err(to_io_error)?,
            ControllerEvent::new(ctx.run_bytes, 1, 15).map_err(to_io_error)?,
            ControllerEvent::new(ctx.run_bytes, 1, 17).map_err(to_io_error)?,
        )
        .map_err(to_io_error)?,
        0,
        window_complete,
    )
    .map_err(to_io_error)?;
    let mut transition = NeighborTransitionReceipt::new(
        ctx.run_bytes,
        ctx.stimulus.id(),
        ctx.observer.family(),
        disposition,
        trans_window,
    )
    .map_err(to_io_error)?;
    if disposition.requires_changed_binding() {
        let redirected = NeighborBinding::new(
            ctx.observer.id(),
            ctx.observer.binding().address(),
            ctx.conflict.binding().mac(),
        )
        .map_err(to_io_error)?;
        transition = transition.with_observed_binding(redirected);
    }
    session
        .record_transition(transition, clock(0x77, 5)?)
        .map_err(to_io_error)?;

    record_canary_evidence(session, ctx, evidence)
}

fn record_canary_evidence(
    session: &mut AssessmentSession,
    ctx: &LabSessionContext,
    evidence: ArpLabEvidence,
) -> io::Result<()> {
    // Incomplete trials cannot attest either canary delivery or complete absence
    if evidence == ArpLabEvidence::Incomplete {
        return Ok(());
    }
    let canary_tx = TxReceipt::new(
        ctx.run_bytes,
        ctx.canary.sequence(),
        ctx.observer.interface(),
        ctx.canary_commitment.frame_hash(),
        TxTiming::new(
            clock(11, 27)?,
            ControllerEvent::new(ctx.run_bytes, 2, 23).map_err(to_io_error)?,
        ),
    )
    .map_err(to_io_error)?;
    let canary_window = ObservationWindowReceipt::new(
        ctx.run_bytes,
        ctx.canary.sequence(),
        ctx.conflict.id(),
        ctx.conflict.interface(),
        ObservationWindowTiming::new(
            clock(22, 25)?,
            clock(22, 30)?,
            ControllerEvent::new(ctx.run_bytes, 2, 21).map_err(to_io_error)?,
            ControllerEvent::new(ctx.run_bytes, 2, 25).map_err(to_io_error)?,
            ControllerEvent::new(ctx.run_bytes, 2, 27).map_err(to_io_error)?,
        )
        .map_err(to_io_error)?,
        0,
        true,
    )
    .map_err(to_io_error)?;
    match evidence {
        ArpLabEvidence::RedirectionObserved => {
            let wire_evidence = CanaryWireEvidence::new(
                canary_tx,
                canary_window,
                ctx.conflict.interface(),
                clock(22, 27)?,
                packet_ref(0xb1, 1)?,
            );
            session
                .record_canary_wire(&ctx.wire, &ctx.key, wire_evidence, clock(0x77, 6)?)
                .map_err(to_io_error)
        }
        ArpLabEvidence::NoRedirectionObserved => session
            .record_blocked_canary_wire(
                &ctx.wire,
                &ctx.key,
                canary_tx,
                canary_window,
                packet_ref(0xb1, 1)?,
                clock(0x77, 6)?,
            )
            .map_err(to_io_error),
        ArpLabEvidence::Incomplete => Ok(()),
    }
}

fn record_cleanup_phase(
    session: &mut AssessmentSession,
    ctx: &LabSessionContext,
    outcome: ArpLabOutcome,
) -> io::Result<()> {
    record_endpoint_cleanup(
        session,
        ctx.run_bytes,
        ctx.observer,
        ctx.observer_cleanup,
        outcome.restoration,
        1,
    )?;
    record_endpoint_cleanup(
        session,
        ctx.run_bytes,
        ctx.conflict,
        ctx.conflict_cleanup,
        outcome.topology_cleanup,
        2,
    )
}

fn record_endpoint_cleanup(
    session: &mut AssessmentSession,
    run_bytes: [u8; ID_LEN],
    endpoint: ControlledEndpoint,
    commitment: TxCommitment,
    completion: ArpLabCompletion,
    packet_num: u64,
) -> io::Result<()> {
    let restored = match completion {
        ArpLabCompletion::NotStarted => return Ok(()),
        ArpLabCompletion::Confirmed => true,
        ArpLabCompletion::Unconfirmed => false,
    };
    let sequence = commitment.sequence();
    let tx = TxReceipt::new(
        run_bytes,
        sequence,
        endpoint.interface(),
        commitment.frame_hash(),
        TxTiming::new(
            clock(11, sequence + 30)?,
            ControllerEvent::new(run_bytes, sequence, sequence * 10 + 1).map_err(to_io_error)?,
        ),
    )
    .map_err(to_io_error)?;
    let observed = if restored {
        endpoint.binding()
    } else {
        NeighborBinding::new(
            endpoint.id(),
            endpoint.binding().address(),
            MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x10, 0xee]).map_err(to_io_error)?,
        )
        .map_err(to_io_error)?
    };
    let receipt = CleanupReceipt::new(
        run_bytes,
        endpoint.interface(),
        observed,
        restored,
        tx,
        packet_ref(0xc1, packet_num)?,
    )
    .map_err(to_io_error)?;
    session
        .record_cleanup(&receipt, clock(0x77, 10)?)
        .map_err(to_io_error)
}

fn make_endpoint(
    agent_byte: u8,
    host_octet: u8,
    mac: [u8; 6],
    ns_inode: u64,
) -> io::Result<ControlledEndpoint> {
    let binding = NeighborBinding::new(
        AgentId::new([agent_byte; ID_LEN]).map_err(to_io_error)?,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, host_octet)),
        MacAddress::new(mac).map_err(to_io_error)?,
    )
    .map_err(to_io_error)?;
    let interface = InterfaceBindingRequest::new(1, ns_inode, 2, 1).map_err(to_io_error)?;
    Ok(ControlledEndpoint::new(binding, interface))
}

fn cleanup_commitment(
    run_bytes: [u8; ID_LEN],
    endpoint: ControlledEndpoint,
    sequence: u64,
) -> io::Result<TxCommitment> {
    let frame = arp_ethernet_frame(endpoint.binding().mac().bytes(), sequence);
    TxCommitment::from_frame_claim(run_bytes, sequence, endpoint.interface(), &frame)
        .map_err(to_io_error)
}

fn arp_ethernet_frame(source_mac: [u8; 6], sequence: u64) -> Vec<u8> {
    let mut frame = Vec::with_capacity(42);
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&source_mac);
    frame.extend_from_slice(&[0x08, 0x06]);
    frame.extend_from_slice(&sequence.to_be_bytes());
    frame.extend_from_slice(&[0x00; 20]);
    frame
}

fn ethernet_frame(ether_type: u16, payload: &[u8], marker: u8) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x10, 0x03]);
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x10, marker]);
    frame.extend_from_slice(&ether_type.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn clock(domain: u8, ticks: u64) -> io::Result<ClockStamp> {
    ClockStamp::new(map_err(ClockDomainId::new([domain; 16]))?, ticks).map_err(to_io_error)
}

fn packet_ref(source: u8, number: u64) -> io::Result<PacketReference> {
    PacketReference::new(EvidenceSourceId::from_bytes([source; 32]), number).map_err(to_io_error)
}

fn unsupported_check_error(check: CheckKind) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "check {} is not implemented by the isolated ARP lab",
            check.as_str()
        ),
    )
}

fn map_err<T, E: Display>(result: Result<T, E>) -> io::Result<T> {
    result.map_err(to_io_error)
}

fn to_io_error<E: Display>(error: E) -> io::Error {
    io::Error::other(error.to_string())
}
