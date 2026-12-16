//! Active DTP trunk-negotiation assessment with one fixed finite advertisement burst

use std::{
    fmt,
    num::NonZeroU8,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

use l2_onpath::MacAddress;

use crate::{
    ActiveLink, Limits, RunError,
    session::{MAX_OBSERVATIONS, deadline_for},
};

use super::{
    DtpAdministrativeStatus, DtpAdvertisement, DtpObservation, DtpOperatingStatus, DtpReport,
    DtpTrunkEncapsulation, wire,
};

/// Fixed number of advertisements used to enter the DTP state machine
pub const DTP_PROBE_SENDS: u8 = 3;
/// Largest finite advertisement sequence admitted by one DTP assessment
pub const DTP_MAX_SENDS: u8 = 8;
const MIN_INTERVAL: Duration = Duration::from_millis(10);
const MAX_INTERVAL: Duration = Duration::from_secs(1);
const MAX_DOMAIN_LEN: usize = 32;

/// One active DTP probe cannot be prepared
#[derive(Debug)]
#[non_exhaustive]
pub enum DtpProbeError {
    /// Domain bytes must be printable ASCII and no longer than 32 bytes
    InvalidDomain,
    /// The fixed three-packet interval must be between 10 ms and 1 second
    InvalidInterval,
    /// Status, encapsulation, sender identity, or repetition count is outside the typed profile
    InvalidProfile,
    /// The requested finite sequence cannot complete within the admitted timeout
    InvalidSchedule,
    /// The Ethernet encoder rejected the fixed advertisement
    Encode(l2_core::EncodeError),
}

impl fmt::Display for DtpProbeError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain => {
                output.write_str("DTP domain must be at most 32 printable ASCII bytes")
            }
            Self::InvalidInterval => {
                output.write_str("DTP interval must be between 10 and 1000 milliseconds")
            }
            Self::InvalidProfile => output.write_str("invalid typed DTP advertisement profile"),
            Self::InvalidSchedule => {
                output.write_str("DTP advertisement schedule exceeds the admitted timeout")
            }
            Self::Encode(error) => write!(output, "cannot encode DTP advertisement: {error}"),
        }
    }
}

impl std::error::Error for DtpProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encode(error) => Some(error),
            Self::InvalidDomain
            | Self::InvalidInterval
            | Self::InvalidProfile
            | Self::InvalidSchedule => None,
        }
    }
}

/// Validated fields for a version 1 DTP advertisement
#[derive(Clone)]
pub struct DtpProfile {
    domain: Vec<u8>,
    status: u8,
    trunk_type: u8,
    sender_id: MacAddress,
}

impl fmt::Debug for DtpProfile {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("DtpProfile")
            .field("domain_len", &self.domain.len())
            .field("status", &self.status)
            .field("trunk_type", &self.trunk_type)
            .field("sender_id", &self.sender_id)
            .finish_non_exhaustive()
    }
}

impl DtpProfile {
    /// Construct a typed `DTPv1` profile from recognized protocol states
    ///
    /// # Errors
    /// Rejects overlong/non-printable domains and unrecognized administrative encapsulations
    pub fn new(
        domain: &[u8],
        operating: DtpOperatingStatus,
        administrative: DtpAdministrativeStatus,
        operating_encapsulation: DtpTrunkEncapsulation,
        administrative_encapsulation: DtpTrunkEncapsulation,
        sender_id: MacAddress,
    ) -> Result<Self, DtpProbeError> {
        validate_domain(domain)?;
        let status = status_byte(operating, administrative).ok_or(DtpProbeError::InvalidProfile)?;
        let trunk_type = trunk_type_byte(operating_encapsulation, administrative_encapsulation)
            .ok_or(DtpProbeError::InvalidProfile)?;
        Ok(Self {
            domain: domain.to_vec(),
            status,
            trunk_type,
            sender_id,
        })
    }

    fn desirable(source_mac: MacAddress, domain: &[u8]) -> Result<Self, DtpProbeError> {
        Self::new(
            domain,
            DtpOperatingStatus::Access,
            DtpAdministrativeStatus::Desirable,
            DtpTrunkEncapsulation::Dot1q,
            DtpTrunkEncapsulation::Dot1q,
            source_mac,
        )
    }

    fn wire_domain(&self) -> Vec<u8> {
        if self.domain.is_empty() {
            vec![0_u8; 8]
        } else {
            let mut value = Vec::with_capacity(self.domain.len() + 1);
            value.extend_from_slice(&self.domain);
            value.push(0);
            value
        }
    }
}

/// Three fixed Dynamic Desirable advertisements and a bounded response window
#[derive(Clone)]
pub struct DtpProbe {
    source_mac: MacAddress,
    profile: DtpProfile,
    repetitions: NonZeroU8,
    interval: Duration,
    limits: Limits,
    frame: Vec<u8>,
}

impl fmt::Debug for DtpProbe {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_struct("DtpProbe")
            .field("source_mac", &self.source_mac)
            .field("profile", &self.profile)
            .field("repetitions", &self.repetitions)
            .field("interval", &self.interval)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl DtpProbe {
    /// Prepare the exact DTP advertisement burst
    ///
    /// An empty domain uses the eight-zero default used by Yersinia. A nonempty domain is encoded
    /// with one trailing zero as Cisco DTP advertisements conventionally carry it.
    ///
    /// # Errors
    /// Rejects invalid domain bytes, intervals outside the fixed bound, or encoding failures
    pub fn new(
        source_mac: MacAddress,
        domain: &[u8],
        interval: Duration,
        limits: Limits,
    ) -> Result<Self, DtpProbeError> {
        let profile = DtpProfile::desirable(source_mac, domain)?;
        Self::with_profile(
            source_mac,
            profile,
            NonZeroU8::new(DTP_PROBE_SENDS).unwrap_or(NonZeroU8::MIN),
            interval,
            limits,
        )
    }

    /// Prepare a finite sequence from an explicit typed `DTPv1` profile
    ///
    /// # Errors
    /// Rejects invalid intervals, more than eight sends, impossible schedules, or encoding errors
    pub fn with_profile(
        source_mac: MacAddress,
        profile: DtpProfile,
        repetitions: NonZeroU8,
        interval: Duration,
        limits: Limits,
    ) -> Result<Self, DtpProbeError> {
        if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval)
            || !interval.subsec_nanos().is_multiple_of(1_000_000)
        {
            return Err(DtpProbeError::InvalidInterval);
        }
        if repetitions.get() > DTP_MAX_SENDS {
            return Err(DtpProbeError::InvalidProfile);
        }
        let gaps = u32::from(repetitions.get().saturating_sub(1));
        if interval
            .checked_mul(gaps)
            .is_none_or(|required| required >= limits.timeout())
        {
            return Err(DtpProbeError::InvalidSchedule);
        }
        let frame = wire::encode_profile(
            source_mac,
            &profile.wire_domain(),
            profile.status,
            profile.trunk_type,
            profile.sender_id,
        )
        .map_err(DtpProbeError::Encode)?;
        Ok(Self {
            source_mac,
            profile,
            repetitions,
            interval,
            limits,
            frame,
        })
    }

    /// Derive a finite Dynamic-Desirable continuation from one decoded peer advertisement
    ///
    /// The peer's operating status and recognized encapsulation are copied while the local
    /// administrative status remains Desirable. This mirrors negotiation without trusting raw
    /// peer bytes or opening an indefinite keepalive loop.
    ///
    /// # Errors
    /// Rejects incomplete/unrecognized peer fields, invalid sequence bounds, or encoding errors
    pub fn adapt_to_peer(
        &self,
        peer: &DtpAdvertisement,
        repetitions: NonZeroU8,
        interval: Duration,
    ) -> Result<Self, DtpProbeError> {
        let operating = peer
            .status()
            .map(super::DtpStatus::operating)
            .ok_or(DtpProbeError::InvalidProfile)?;
        let operating_encapsulation = peer
            .trunk_type()
            .map(super::DtpTrunkType::operating)
            .ok_or(DtpProbeError::InvalidProfile)?;
        let administrative_encapsulation = match operating_encapsulation {
            DtpTrunkEncapsulation::Native
            | DtpTrunkEncapsulation::Isl
            | DtpTrunkEncapsulation::Dot1q => operating_encapsulation,
            DtpTrunkEncapsulation::Negotiated | DtpTrunkEncapsulation::Other(_) => {
                return Err(DtpProbeError::InvalidProfile);
            }
        };
        let profile = DtpProfile::new(
            &self.profile.domain,
            operating,
            DtpAdministrativeStatus::Desirable,
            operating_encapsulation,
            administrative_encapsulation,
            self.source_mac,
        )?;
        Self::with_profile(self.source_mac, profile, repetitions, interval, self.limits)
    }

    /// Return the interface MAC encoded as Ethernet source and sender identifier
    #[must_use]
    pub const fn source_mac(&self) -> MacAddress {
        self.source_mac
    }

    /// Borrow the validated operator domain before protocol wire encoding
    ///
    /// The encoder adds a trailing zero to a nonempty domain and uses eight zero bytes for an
    /// empty domain. Keeping that transformation out of the helper intent makes reconstruction
    /// canonical and prevents wire padding from being interpreted as user input.
    #[must_use]
    pub fn domain(&self) -> &[u8] {
        &self.profile.domain
    }

    /// Return the finite send count
    #[must_use]
    pub const fn repetitions(&self) -> NonZeroU8 {
        self.repetitions
    }

    /// Return the enforced interval between the three advertisements
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Return the admitted capture limits
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Borrow the exact FCS-free advertisement sent on each attempt
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// Run the three-advertisement assessment under the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the wire operation begins
    pub fn run(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
    ) -> Result<DtpReport, RunError> {
        self.run_until(link, cancelled, deadline_for(self.limits)?)
    }

    /// Run under a shared deadline that cannot extend the configured timeout
    ///
    /// # Errors
    /// Returns an allocation or deadline error before the wire operation begins
    pub fn run_until(
        &self,
        link: &mut impl ActiveLink,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<DtpReport, RunError> {
        let collected = crate::session::collect_burst_until(
            link,
            self.frame(),
            self.repetitions,
            self.interval,
            self.limits,
            cancelled,
            deadline,
            MAX_OBSERVATIONS,
            |frame, _| {
                wire::classify(frame.bytes()).map_or(
                    crate::session::CollectAction::Unmatched,
                    |evidence| {
                        crate::session::CollectAction::Retain(DtpObservation { frame, evidence })
                    },
                )
            },
        )?;
        Ok(DtpReport {
            observations: collected.observations,
            unmatched_packets: collected.unmatched_packets,
            summary: collected.summary,
        })
    }
}

fn validate_domain(domain: &[u8]) -> Result<(), DtpProbeError> {
    if !crate::wire::is_printable_ascii(domain, 0, MAX_DOMAIN_LEN) {
        return Err(DtpProbeError::InvalidDomain);
    }
    Ok(())
}

const fn status_byte(
    operating: DtpOperatingStatus,
    administrative: DtpAdministrativeStatus,
) -> Option<u8> {
    let operating_bits = match operating {
        DtpOperatingStatus::Access => 0,
        DtpOperatingStatus::Trunk => 0x80,
    };
    let administrative_bits = match administrative {
        DtpAdministrativeStatus::On => 1,
        DtpAdministrativeStatus::Off => 2,
        DtpAdministrativeStatus::Desirable => 3,
        DtpAdministrativeStatus::Auto => 4,
        DtpAdministrativeStatus::Other(_) => return None,
    };
    Some(operating_bits | administrative_bits)
}

const fn trunk_type_byte(
    operating: DtpTrunkEncapsulation,
    administrative: DtpTrunkEncapsulation,
) -> Option<u8> {
    let operating_bits = match operating {
        DtpTrunkEncapsulation::Native => 1 << 5,
        DtpTrunkEncapsulation::Isl => 2 << 5,
        DtpTrunkEncapsulation::Dot1q => 5 << 5,
        DtpTrunkEncapsulation::Negotiated | DtpTrunkEncapsulation::Other(_) => return None,
    };
    let administrative_bits = match administrative {
        DtpTrunkEncapsulation::Negotiated => 0,
        DtpTrunkEncapsulation::Native => 1,
        DtpTrunkEncapsulation::Isl => 2,
        DtpTrunkEncapsulation::Dot1q => 5,
        DtpTrunkEncapsulation::Other(_) => return None,
    };
    Some(operating_bits | administrative_bits)
}
