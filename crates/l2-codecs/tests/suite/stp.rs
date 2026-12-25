use l2_codecs::{BridgeId, PortRole, StpBpduType, StpContext, StpError, StpVersion, decode_stp};

const ROOT_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
const BRIDGE_MAC: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];

fn tree_bpdu(version: u8, kind: u8, flags: u8) -> Vec<u8> {
    let mut bytes = vec![0, 0, version, kind, flags];
    bytes.extend(0x8001_u16.to_be_bytes());
    bytes.extend(ROOT_MAC);
    bytes.extend(0x0000_0010_u32.to_be_bytes());
    bytes.extend(0x9002_u16.to_be_bytes());
    bytes.extend(BRIDGE_MAC);
    bytes.extend(0x8001_u16.to_be_bytes());
    for timer in [0x0100_u16, 0x1400, 0x0200, 0x0f00] {
        bytes.extend(timer.to_be_bytes());
    }
    bytes
}

fn configuration_bpdu() -> Vec<u8> {
    tree_bpdu(0, 0, 0x81)
}

fn rstp_bpdu() -> Vec<u8> {
    let mut bytes = tree_bpdu(2, 2, 0x7e);
    bytes.push(0);
    bytes
}

#[test]
fn decodes_configuration_bpdu_fields() -> Result<(), StpError> {
    let bytes = configuration_bpdu();
    let frame = decode_stp(&bytes)?;

    assert_eq!(frame.raw, &bytes);
    assert_eq!(frame.version, StpVersion::Stp);
    assert_eq!(frame.bpdu_type, StpBpduType::Configuration);
    assert_eq!(frame.flags.raw, 0x81);
    assert!(frame.flags.topology_change());
    assert!(frame.flags.topology_change_ack());
    assert_eq!(frame.root, Some(BridgeId::from_wire(0x8001, ROOT_MAC)));
    assert_eq!(frame.bridge, Some(BridgeId::from_wire(0x9002, BRIDGE_MAC)));
    assert_eq!(frame.cost, Some(16));
    assert_eq!(frame.port.map(|port| port.raw), Some(0x8001));
    assert_eq!(frame.timers.map(|timers| timers.message_age), Some(0x0100));
    assert_eq!(frame.padding, []);
    Ok(())
}

#[test]
fn decodes_raw_and_llc_rstp() -> Result<(), StpError> {
    let bpdu = rstp_bpdu();
    let frame = decode_stp(&bpdu)?;
    assert_eq!(frame.version, StpVersion::Rstp);
    assert_eq!(frame.bpdu_type, StpBpduType::Rapid);
    assert_eq!(frame.flags.port_role(), PortRole::Designated);
    assert!(frame.flags.proposal());
    assert!(frame.flags.learning());
    assert!(frame.flags.forwarding());
    assert!(frame.flags.agreement());
    assert_eq!(frame.version_1_length, Some(0));

    let mut llc = vec![0x42, 0x42, 0x03];
    llc.extend_from_slice(&bpdu);
    llc.extend([0xaa, 0xbb]);
    let encapsulated = decode_stp(&llc)?;
    assert_eq!(encapsulated.llc.map(|header| header.control), Some(3));
    assert_eq!(encapsulated.padding, [0xaa, 0xbb]);
    assert_eq!(encapsulated.raw, &bpdu);
    assert_eq!(encapsulated.wire, &llc);
    Ok(())
}

#[test]
fn tcn_bpdu_without_tree_fields() -> Result<(), StpError> {
    let bytes = [0, 0, 0, 0x80, 0xaa, 0xbb];
    let frame = decode_stp(&bytes)?;

    assert_eq!(frame.version, StpVersion::Stp);
    assert_eq!(frame.bpdu_type, StpBpduType::TopologyChange);
    assert_eq!(frame.root, None);
    assert_eq!(frame.bridge, None);
    assert_eq!(frame.port, None);
    assert_eq!(frame.cost, None);
    assert_eq!(frame.timers, None);
    assert_eq!(frame.padding, &[0xaa, 0xbb]);
    Ok(())
}

#[test]
fn minimum_tcn_header_without_padding() -> Result<(), StpError> {
    let frame = decode_stp(&[0, 0, 0, 0x80])?;

    assert_eq!(frame.raw, &[0, 0, 0, 0x80]);
    assert_eq!(frame.padding, []);
    Ok(())
}

#[test]
fn rejects_invalid_stp_headers() {
    assert_eq!(
        decode_stp(&[0, 1, 0, 0]),
        Err(StpError::InvalidProtocolIdentifier { value: 1 })
    );
    for value in [1, 3] {
        assert_eq!(
            decode_stp(&[0, 0, value, 0]),
            Err(StpError::UnsupportedVersion { value })
        );
    }
    for version in [0, 2] {
        assert_eq!(
            decode_stp(&[0, 0, version, 3]),
            Err(StpError::UnsupportedType { version, value: 3 })
        );
    }

    let mut extension = tree_bpdu(2, 2, 0x7e);
    extension.push(1);
    assert_eq!(
        decode_stp(&extension),
        Err(StpError::UnsupportedExtension {
            version: 2,
            length: 1
        })
    );
}

#[test]
fn llc_truncation_invalid_llc_values() {
    assert_eq!(
        decode_stp(&[0x42, 0x42]),
        Err(StpError::Truncated {
            context: l2_codecs::StpContext::LlcHeader,
            needed: 3,
            available: 2,
        })
    );
    assert_eq!(
        decode_stp(&[0x42, 0x41, 0x03]),
        Err(StpError::InvalidLlc {
            dsap: 0x42,
            ssap: 0x41,
            control: 0x03,
        })
    );
}

#[test]
fn keeps_the_frame_budget_bounded() {
    let bytes = vec![0; l2_codecs::MAX_FRAME_LEN + 1];
    assert_eq!(
        decode_stp(&bytes),
        Err(StpError::FrameTooLong {
            length: l2_codecs::MAX_FRAME_LEN + 1,
            max: l2_codecs::MAX_FRAME_LEN,
        })
    );

    let mut exact = configuration_bpdu();
    exact.resize(l2_codecs::MAX_FRAME_LEN, 0);
    assert!(decode_stp(&exact).is_ok());
}

#[test]
fn reports_first_missing_field() -> Result<(), Box<dyn std::error::Error>> {
    for bytes in [configuration_bpdu(), rstp_bpdu(), vec![0, 0, 0, 0x80]] {
        // The final RSTP length byte is part of the required configuration body
        let mut start = 0;
        for needed in [4, 5, 13, 17, 25, 27, 29, 31, 33, 35, 36] {
            if needed > bytes.len() {
                break;
            }
            let context = if needed == 4 {
                StpContext::CommonHeader
            } else {
                StpContext::ConfigurationBody
            };
            for available in start..needed {
                let input = bytes.get(..available).ok_or("missing BPDU prefix")?;
                assert_eq!(
                    decode_stp(input),
                    Err(StpError::Truncated {
                        context,
                        needed,
                        available
                    }),
                    "prefix {available} of {} bytes",
                    bytes.len()
                );
            }
            start = needed;
        }
        assert_eq!(decode_stp(&bytes)?.raw, bytes);
    }
    Ok(())
}

#[test]
fn stp_error_context_diagnostic_text() {
    let contexts = [
        StpContext::LlcHeader,
        StpContext::CommonHeader,
        StpContext::ConfigurationBody,
        StpContext::RapidExtension,
    ];
    for context in contexts {
        assert_ne!(context.to_string(), "");
    }

    let errors = [
        StpError::FrameTooLong { length: 2, max: 1 },
        StpError::Truncated {
            context: StpContext::CommonHeader,
            needed: 4,
            available: 1,
        },
        StpError::InvalidLlc {
            dsap: 0x42,
            ssap: 0x41,
            control: 0x03,
        },
        StpError::InvalidProtocolIdentifier { value: 1 },
        StpError::UnsupportedVersion { value: 3 },
        StpError::UnsupportedType {
            version: 0,
            value: 3,
        },
        StpError::UnsupportedExtension {
            version: 2,
            length: 1,
        },
    ];
    for error in errors {
        assert_ne!(error.to_string(), "");
    }
}

#[test]
fn llc_version_and_type_must_agree() {
    for (version, value) in [(0, 2), (2, 0), (2, 0x80)] {
        assert_eq!(
            decode_stp(&[0x42, 0x42, 3, 0, 0, version, value]),
            Err(StpError::UnsupportedType { version, value })
        );
    }
    // An MSTP header shares the rapid type but requires a different body
    assert_eq!(
        decode_stp(&[0x42, 0x42, 3, 0, 0, 3, 2]),
        Err(StpError::UnsupportedVersion { value: 3 })
    );
}
