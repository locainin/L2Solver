use std::{io, net::Ipv6Addr, time::Duration};

use l2_active::{
    Limits,
    discovery::{DcbxApplicationSelector, DcbxTsa},
    dot1q::{QinQStack, QinQTag, QinQTpid},
    dot1x::EapolKeyRelayDirection,
    first_hop::{
        glbp::GlbpGatewayState,
        hsrp::{HsrpOpcode, HsrpState},
    },
    lacp::{LacpParticipant, LacpState},
    pagp::{PagpFlags, PagpLearnCapability, PagpParticipant},
    udld::{UdldFlags, UdldIdentity},
};
use l2_canary::CanaryIdentity;

use crate::{
    InterfaceInfo,
    intent::ActiveAssessmentAcknowledgement,
    wire::{Reader, Writer},
};

macro_rules! wire_enum {
    ($to_wire:ident, $from_wire:ident, $ty:ty { $($variant:path => $code:pat_param => $val:expr),+ $(,)? }) => {
        pub(super) const fn $to_wire(value: $ty) -> u8 {
            match value {
                $($variant => $val,)+
            }
        }

        pub(super) fn $from_wire(value: u8) -> io::Result<$ty> {
            match value {
                $($code => Ok($variant),)+
                _ => Err(crate::wire::invalid_record()),
            }
        }
    };
}

wire_enum!(eapol_key_direction_wire, read_eapol_key_direction, EapolKeyRelayDirection {
    EapolKeyRelayDirection::AuthenticatorToSupplicant => 0 => 0,
    EapolKeyRelayDirection::SupplicantToAuthenticator => 1 => 1,
});

wire_enum!(dcbx_tsa_wire, read_dcbx_tsa, DcbxTsa {
    DcbxTsa::Strict => 0 => 0,
    DcbxTsa::CreditBasedShaper => 1 => 1,
    DcbxTsa::EnhancedTransmissionSelection => 2 => 2,
    DcbxTsa::VendorSpecific => u8::MAX => u8::MAX,
});

wire_enum!(dcbx_selector_wire, read_dcbx_selector, DcbxApplicationSelector {
    DcbxApplicationSelector::EtherType => 1 => 1,
    DcbxApplicationSelector::TcpOrSctp => 2 => 2,
    DcbxApplicationSelector::UdpOrDccp => 3 => 3,
    DcbxApplicationSelector::AnyTransportPort => 4 => 4,
});

wire_enum!(hsrp_opcode_wire, read_hsrp_opcode, HsrpOpcode {
    HsrpOpcode::Hello => 0 => 0,
    HsrpOpcode::Coup => 1 => 1,
    HsrpOpcode::Resign => 2 => 2,
});

wire_enum!(hsrp_state_wire, read_hsrp_state, HsrpState {
    HsrpState::Initial => 0 => 0,
    HsrpState::Learn => 1 => 1,
    HsrpState::Listen => 2 => 2,
    HsrpState::Speak => 4 => 4,
    HsrpState::Standby => 8 => 8,
    HsrpState::Active => 16 => 16,
});

pub(super) fn copy_optional(value: Option<&[u8]>) -> io::Result<Option<Vec<u8>>> {
    value.map(crate::buffer::copy).transpose()
}

pub(super) fn write_canary_identity(writer: &mut Writer, identity: CanaryIdentity) {
    writer.bytes(identity.run_id().as_bytes());
    writer.bytes(identity.source_agent_id().as_bytes());
    writer.bytes(identity.destination_agent_id().as_bytes());
}

pub(super) fn read_canary_identity(reader: &mut Reader<'_>) -> io::Result<CanaryIdentity> {
    CanaryIdentity::new(
        l2_canary::RunId::from_recorded(reader.array::<{ l2_canary::ID_LEN }>()?)
            .map_err(invalid_input)?,
        l2_canary::AgentId::new(reader.array::<{ l2_canary::ID_LEN }>()?).map_err(invalid_input)?,
        l2_canary::AgentId::new(reader.array::<{ l2_canary::ID_LEN }>()?).map_err(invalid_input)?,
    )
    .map_err(invalid_input)
}

pub(super) fn write_qinq_stack(writer: &mut Writer, stack: QinQStack) {
    write_qinq_tag(writer, stack.outer());
    write_qinq_tag(writer, stack.inner());
}

pub(super) fn write_qinq_tag(writer: &mut Writer, tag: QinQTag) {
    writer.u8(match tag.tpid() {
        QinQTpid::Customer => 0,
        QinQTpid::Service => 1,
    });
    writer.u16(tag.vlan());
    writer.u8(tag.pcp());
    writer.bool(tag.dei());
}

pub(super) fn read_qinq_stack(reader: &mut Reader<'_>) -> io::Result<QinQStack> {
    Ok(QinQStack::new(
        read_qinq_tag(reader)?,
        read_qinq_tag(reader)?,
    ))
}

pub(super) fn read_qinq_tag(reader: &mut Reader<'_>) -> io::Result<QinQTag> {
    let tpid = match reader.u8()? {
        0 => QinQTpid::Customer,
        1 => QinQTpid::Service,
        _ => return Err(crate::wire::invalid_record()),
    };
    QinQTag::new(tpid, reader.u16()?, reader.u8()?, reader.bool()?).map_err(invalid_input)
}

pub(super) fn write_optional_bytes(writer: &mut Writer, value: Option<&[u8]>) -> io::Result<()> {
    writer.bool(value.is_some());
    if let Some(value) = value {
        writer.u8_bytes(value)?;
    }
    Ok(())
}

pub(super) fn read_optional_bytes(reader: &mut Reader<'_>) -> io::Result<Option<Vec<u8>>> {
    reader
        .bool()?
        .then(|| reader.u8_slice().and_then(crate::buffer::copy))
        .transpose()
}

pub(super) fn write_optional_ipv4(writer: &mut Writer, value: Option<std::net::Ipv4Addr>) {
    writer.bool(value.is_some());
    if let Some(value) = value {
        writer.ipv4(value);
    }
}

pub(super) fn read_optional_ipv4(
    reader: &mut Reader<'_>,
) -> io::Result<Option<std::net::Ipv4Addr>> {
    reader.bool()?.then(|| reader.ipv4()).transpose()
}

pub(super) fn read_dcbx_algorithms(reader: &mut Reader<'_>) -> io::Result<[DcbxTsa; 8]> {
    let mut algorithms = [DcbxTsa::Strict; 8];
    for algorithm in &mut algorithms {
        *algorithm = read_dcbx_tsa(reader.u8()?)?;
    }
    Ok(algorithms)
}

pub(super) fn duration_millis(value: Duration) -> io::Result<u16> {
    u16::try_from(value.as_millis()).map_err(io::Error::other)
}

pub(super) fn duration_millis_u32(value: Duration) -> io::Result<u32> {
    u32::try_from(value.as_millis()).map_err(io::Error::other)
}

pub(super) fn duration_millis_u64(value: Duration) -> io::Result<u64> {
    u64::try_from(value.as_millis()).map_err(io::Error::other)
}

pub(super) fn validate_ipv6_on_link(
    info: &InterfaceInfo,
    local: Ipv6Addr,
    peer: Ipv6Addr,
    label: &str,
) -> io::Result<()> {
    let assignment = info
        .ipv6_assignments()
        .iter()
        .copied()
        .find(|assignment| assignment.address() == local)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} source is not assigned to the selected interface"),
            )
        })?;
    if assignment.contains(peer) && local.is_unicast_link_local() == peer.is_unicast_link_local() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} peer is outside the selected interface prefix"),
        ))
    }
}

pub(super) fn validate_ipv6_pair_on_link(
    info: &InterfaceInfo,
    first: Ipv6Addr,
    second: Ipv6Addr,
    label: &str,
) -> io::Result<()> {
    if info.ipv6_assignments().iter().copied().any(|assignment| {
        assignment.contains(first)
            && assignment.contains(second)
            && assignment.address().is_unicast_link_local() == first.is_unicast_link_local()
            && first.is_unicast_link_local() == second.is_unicast_link_local()
    }) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} endpoints are outside the selected interface prefix"),
        ))
    }
}

pub(super) fn read_glbp_state(value: u8) -> io::Result<GlbpGatewayState> {
    match value {
        8 => Ok(GlbpGatewayState::Speak),
        32 => Ok(GlbpGatewayState::Active),
        _ => Err(crate::wire::invalid_record()),
    }
}

pub(super) fn write_lacp_participant(writer: &mut Writer, participant: LacpParticipant) {
    writer.u16(participant.system_priority());
    writer.bytes(&participant.system().bytes());
    writer.u16(participant.key());
    writer.u16(participant.port_priority());
    writer.u16(participant.port());
    writer.u8(participant.state().raw());
}

pub(super) fn read_lacp_participant(reader: &mut Reader<'_>) -> io::Result<LacpParticipant> {
    let system_priority = reader.u16()?;
    let system = reader.mac()?;
    let key = reader.u16()?;
    let port_priority = reader.u16()?;
    let port = reader.u16()?;
    let raw = reader.u8()?;
    let state = LacpState::new(
        raw & 1 != 0,
        raw & 2 != 0,
        raw & 4 != 0,
        raw & 8 != 0,
        raw & 16 != 0,
        raw & 32 != 0,
        raw & 64 != 0,
        raw & 128 != 0,
    );
    LacpParticipant::new(system_priority, system, key, port_priority, port, state)
        .map_err(invalid_input)
}

pub(super) fn write_pagp_participant(writer: &mut Writer, participant: PagpParticipant) {
    writer.bytes(&participant.device_id().bytes());
    writer.u8(match participant.learn_capability() {
        PagpLearnCapability::SourceBased => 1,
        PagpLearnCapability::Arbitrary => 2,
    });
    writer.u8(participant.port_priority());
    writer.u32(participant.sent_port_ifindex());
    writer.u32(participant.group_capability());
    writer.u32(participant.group_ifindex());
}

pub(super) fn read_pagp_participant(reader: &mut Reader<'_>) -> io::Result<PagpParticipant> {
    let device_id = reader.mac()?;
    let learn_capability = match reader.u8()? {
        1 => PagpLearnCapability::SourceBased,
        2 => PagpLearnCapability::Arbitrary,
        _ => return Err(crate::wire::invalid_record()),
    };
    PagpParticipant::new(
        device_id,
        learn_capability,
        reader.u8()?,
        reader.u32()?,
        reader.u32()?,
        reader.u32()?,
    )
    .map_err(invalid_input)
}

pub(super) fn read_pagp_flags(raw: u8) -> io::Result<PagpFlags> {
    if raw & !7 != 0 {
        return Err(crate::wire::invalid_record());
    }
    Ok(PagpFlags::new(raw & 1 != 0, raw & 2 != 0, raw & 4 != 0))
}

pub(super) fn write_udld_identity(writer: &mut Writer, identity: &UdldIdentity) -> io::Result<()> {
    writer.u8_bytes(identity.device())?;
    writer.u8_bytes(identity.port())
}

pub(super) fn read_udld_identity(reader: &mut Reader<'_>) -> io::Result<UdldIdentity> {
    let device = reader.u8_slice()?;
    let port = reader.u8_slice()?;
    UdldIdentity::new(device, port).map_err(invalid_input)
}

pub(super) fn read_udld_flags(raw: u8) -> io::Result<UdldFlags> {
    if raw & !3 != 0 {
        return Err(crate::wire::invalid_record());
    }
    Ok(UdldFlags::new(raw & 1 != 0, raw & 2 != 0))
}

pub(super) fn read_acknowledgement(
    reader: &mut Reader<'_>,
) -> io::Result<ActiveAssessmentAcknowledgement> {
    match reader.u8()? {
        1 => Ok(ActiveAssessmentAcknowledgement::from_validated_wire()),
        0 => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "active assessment acknowledgement is required",
        )),
        _ => Err(crate::wire::invalid_record()),
    }
}

pub(super) fn read_trailer(reader: &mut Reader<'_>) -> io::Result<(Limits, std::time::Instant)> {
    let limits = Limits::new(
        Duration::from_millis(u64::from(reader.u32()?)),
        reader.u32()?,
        reader.u64()?,
    )
    .map_err(invalid_input)?;
    let requested = crate::deadline::decode_deadline(reader.u64()?)?;
    Ok((limits, requested))
}

pub(super) fn invalid_input(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}
