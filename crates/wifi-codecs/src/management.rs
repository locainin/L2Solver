use crate::{
    ActionBody, AssociationRequestBody, AssociationResponseBody, AuthenticationBody, BeaconBody,
    BeaconView, ElementIter, ElementsBody, ManagementBody, ManagementError, ManagementFrame,
    ReasonBody, ReassociationRequestBody, element::parse_elements,
};
use wifi_core::{
    FrameKind, ManagementSubtype, WifiFrame,
    wire::{self, WireReadError},
};

const AUTH_ALGORITHM_SAE: u16 = 3;

/// Decode the body of one unprotected management frame
///
/// # Errors
///
/// Returns [`ManagementError`] when the frame is not an unprotected management
/// frame, has not been reassembled, or has malformed fixed fields or elements
pub fn parse_management<'a>(frame: &WifiFrame<'a>) -> Result<ManagementFrame<'a>, ManagementError> {
    let subtype = validate_management(frame)?;
    let bytes = frame.body();
    let body = match subtype {
        ManagementSubtype::Beacon => ManagementBody::Beacon(parse_beacon(bytes)?),
        ManagementSubtype::ProbeResponse => ManagementBody::ProbeResponse(parse_beacon(bytes)?),
        ManagementSubtype::ProbeRequest => {
            ManagementBody::ProbeRequest(ElementsBody::new(parse_elements(bytes)?))
        }
        ManagementSubtype::AssociationRequest => {
            ManagementBody::AssociationRequest(parse_association_request(bytes)?)
        }
        ManagementSubtype::AssociationResponse => {
            ManagementBody::AssociationResponse(parse_association_response(bytes)?)
        }
        ManagementSubtype::ReassociationRequest => {
            ManagementBody::ReassociationRequest(parse_reassociation_request(bytes)?)
        }
        ManagementSubtype::ReassociationResponse => {
            ManagementBody::ReassociationResponse(parse_association_response(bytes)?)
        }
        ManagementSubtype::Authentication => {
            ManagementBody::Authentication(parse_authentication(bytes)?)
        }
        ManagementSubtype::Disassociation => ManagementBody::Disassociation(parse_reason(bytes)?),
        ManagementSubtype::Deauthentication => {
            ManagementBody::Deauthentication(parse_reason(bytes)?)
        }
        ManagementSubtype::Action => ManagementBody::Action(parse_action(bytes)?),
        ManagementSubtype::Other(_) => ManagementBody::Other(bytes),
    };
    Ok(ManagementFrame::new(subtype, body))
}

/// Decode and validate a beacon or probe-response body without allocating
///
/// Validates all information element framing upfront so callers can iterate
/// elements via [`BeaconView::elements`] with zero heap allocations
///
/// # Errors
///
/// Returns [`ManagementError`] when the frame is not an unprotected,
/// non-fragmented beacon or probe response, or has malformed fixed fields or
/// information elements
pub fn parse_beacon_view<'a>(frame: &WifiFrame<'a>) -> Result<BeaconView<'a>, ManagementError> {
    let subtype = validate_management(frame)?;
    if !matches!(
        subtype,
        ManagementSubtype::Beacon | ManagementSubtype::ProbeResponse
    ) {
        return Err(ManagementError::NotManagement);
    }
    let bytes = frame.body();
    map_err(wire::require(bytes, 12), "beacon fixed fields")?;
    let element_bytes = map_err(wire::tail(bytes, 12), "beacon elements")?;
    // Validate element boundaries once upfront to match parse_management error semantics
    for item in ElementIter::new(element_bytes) {
        let _ = item?;
    }
    Ok(BeaconView::new(
        map_err(wire::read_u64_le(bytes, 0), "beacon timestamp")?,
        map_err(wire::read_u16_le(bytes, 8), "beacon interval")?,
        map_err(wire::read_u16_le(bytes, 10), "beacon capability")?,
        element_bytes,
    ))
}

const fn validate_management(frame: &WifiFrame<'_>) -> Result<ManagementSubtype, ManagementError> {
    let FrameKind::Management(subtype) = frame.kind() else {
        return Err(ManagementError::NotManagement);
    };
    if frame.control().protected() {
        return Err(ManagementError::ProtectedBody);
    }
    // Fragment bodies cannot be interpreted before reassembly
    if frame.is_fragmented() {
        return Err(ManagementError::FragmentedBody);
    }
    Ok(subtype)
}

fn parse_beacon(bytes: &[u8]) -> Result<BeaconBody<'_>, ManagementError> {
    map_err(wire::require(bytes, 12), "beacon fixed fields")?;
    Ok(BeaconBody::new(
        map_err(wire::read_u64_le(bytes, 0), "beacon timestamp")?,
        map_err(wire::read_u16_le(bytes, 8), "beacon interval")?,
        map_err(wire::read_u16_le(bytes, 10), "beacon capability")?,
        parse_elements(map_err(wire::tail(bytes, 12), "beacon elements")?)?,
    ))
}

fn parse_association_request(bytes: &[u8]) -> Result<AssociationRequestBody<'_>, ManagementError> {
    map_err(wire::require(bytes, 4), "association request")?;
    Ok(AssociationRequestBody {
        capability: map_err(wire::read_u16_le(bytes, 0), "association capability")?,
        listen_interval: map_err(wire::read_u16_le(bytes, 2), "association listen interval")?,
        elements: parse_elements(map_err(wire::tail(bytes, 4), "association elements")?)?,
    })
}

fn parse_association_response(
    bytes: &[u8],
) -> Result<AssociationResponseBody<'_>, ManagementError> {
    map_err(wire::require(bytes, 6), "association response")?;
    Ok(AssociationResponseBody {
        capability: map_err(wire::read_u16_le(bytes, 0), "association capability")?,
        status: map_err(wire::read_u16_le(bytes, 2), "association status")?,
        association_id: map_err(wire::read_u16_le(bytes, 4), "association ID")?,
        elements: parse_elements(map_err(wire::tail(bytes, 6), "association elements")?)?,
    })
}

fn parse_reassociation_request(
    bytes: &[u8],
) -> Result<ReassociationRequestBody<'_>, ManagementError> {
    map_err(wire::require(bytes, 10), "reassociation request")?;
    Ok(ReassociationRequestBody {
        capability: map_err(wire::read_u16_le(bytes, 0), "reassociation capability")?,
        listen_interval: map_err(wire::read_u16_le(bytes, 2), "reassociation listen interval")?,
        current_access_point: map_err(wire::read_mac(bytes, 4), "current access point")?,
        elements: parse_elements(map_err(wire::tail(bytes, 10), "reassociation elements")?)?,
    })
}

fn parse_authentication(bytes: &[u8]) -> Result<AuthenticationBody<'_>, ManagementError> {
    map_err(wire::require(bytes, 6), "authentication")?;
    let algorithm = map_err(wire::read_u16_le(bytes, 0), "authentication algorithm")?;
    let sequence = map_err(wire::read_u16_le(bytes, 2), "authentication sequence")?;
    let status = map_err(wire::read_u16_le(bytes, 4), "authentication status")?;
    let rest = map_err(wire::tail(bytes, 6), "authentication elements")?;
    // WPA3 SAE (algorithm 3) carries raw fixed crypto fields at offset 6 instead of TLV elements
    let (elements, payload) = if algorithm == AUTH_ALGORITHM_SAE {
        (Vec::new(), rest)
    } else {
        (parse_elements(rest)?, &[][..])
    };
    Ok(AuthenticationBody {
        algorithm,
        sequence,
        status,
        elements,
        payload,
    })
}

fn parse_reason(bytes: &[u8]) -> Result<ReasonBody<'_>, ManagementError> {
    map_err(wire::require(bytes, 2), "reason code")?;
    Ok(ReasonBody {
        reason: map_err(wire::read_u16_le(bytes, 0), "reason code")?,
        trailing: map_err(wire::tail(bytes, 2), "reason trailing bytes")?,
    })
}

const fn parse_action(bytes: &[u8]) -> Result<ActionBody<'_>, ManagementError> {
    let [category, action, payload @ ..] = bytes else {
        return Err(ManagementError::truncated_body(
            "action header",
            2,
            bytes.len(),
        ));
    };
    Ok(ActionBody {
        category: *category,
        action: *action,
        payload,
    })
}

fn map_err<T>(
    result: Result<T, WireReadError>,
    context: &'static str,
) -> Result<T, ManagementError> {
    match result {
        Ok(value) => Ok(value),
        Err(WireReadError::Truncated { needed, available }) => {
            Err(ManagementError::truncated_body(context, needed, available))
        }
        Err(WireReadError::Overflow) => Err(ManagementError::LengthOverflow),
    }
}
