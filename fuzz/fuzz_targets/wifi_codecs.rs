#![no_main]

use l2solver_fuzz::support::seeded_beacon;
use libfuzzer_sys::fuzz_target;
use wifi_codecs::{ElementKind, InformationElement, ManagementBody};

const MAX_FRAME_BYTES: usize = 4_096;

// Decode the raw frame first so management parsing sees the same borrowed body
fuzz_target!(|data: &[u8]| {
    let length = data.len().min(MAX_FRAME_BYTES);
    let Some(input) = data.get(..length) else {
        return;
    };
    exercise_management(input);

    // A seeded beacon keeps information-element and RSN paths reachable while
    // the raw input still supplies arbitrary element bytes
    let seeded = seeded_beacon(input, |frame| {
        // Include representative information-element classes before fuzzed RSN data
        frame.extend_from_slice(&[0, 0, 3, 1, 6, 255, 1, 35]);
        frame.extend_from_slice(&[221, 4, 0x00, 0x50, 0xf2, 1]);
    });
    exercise_management(&seeded);
});

fn exercise_management(input: &[u8]) {
    let Ok(frame) = wifi_core::decode(input) else {
        return;
    };
    let Ok(decoded) = wifi_codecs::parse_management(&frame) else {
        return;
    };
    let _ = decoded.subtype();
    match decoded.body() {
        ManagementBody::AssociationRequest(body) => visit_elements(&body.elements),
        ManagementBody::AssociationResponse(body) | ManagementBody::ReassociationResponse(body) => {
            visit_elements(&body.elements);
        }
        ManagementBody::ReassociationRequest(body) => visit_elements(&body.elements),
        ManagementBody::ProbeRequest(body) => visit_elements(body.elements()),
        ManagementBody::ProbeResponse(body) | ManagementBody::Beacon(body) => {
            visit_elements(body.elements());
        }
        ManagementBody::Authentication(body) => visit_elements(&body.elements),
        ManagementBody::Disassociation(body) | ManagementBody::Deauthentication(body) => {
            let _ = (body.reason, body.trailing);
        }
        ManagementBody::Action(body) => {
            let _ = (body.category, body.action, body.payload);
        }
        ManagementBody::Other(body) => {
            let _ = body;
        }
    }
}

fn visit_elements(elements: &[InformationElement<'_>]) {
    for element in elements.iter().take(wifi_codecs::MAX_INFORMATION_ELEMENTS) {
        let _ = (element.id(), element.bytes(), element.kind());
        if matches!(element.kind(), ElementKind::Rsn | ElementKind::Wpa) {
            let _ = wifi_codecs::parse_security(element);
        }
    }
}
