#![no_main]

use l2_capture::LinkType;
use l2_codecs::{
    passive::{self, TransportHeader, dns::DnsDecoding},
    review::fields,
};
use libfuzzer_sys::fuzz_target;

// Ethernet validation owns framing bounds before protocol fingerprints inspect payloads
fuzz_target!(|data: &[u8]| {
    // Static protocol fields and tag metadata share a 64-scalar review budget
    for link in [LinkType::Ethernet, LinkType::LinuxSll, LinkType::LinuxSll2] {
        let projection = fields(link, data);
        assert!(projection.len() <= 64);
        assert!(
            projection
                .values()
                .all(|&value| u32::try_from(value).is_ok())
        );
        assert_eq!(projection, fields(link, data));
    }
    if let Ok(frame) = l2_core::decode(data) {
        let _ = l2_discovery::discover(&frame);
        let _ = passive::arp_packet(&frame);
        if let Some(ip) = passive::ip_packet(&frame) {
            // An accepted envelope and its trailer partition the captured payload exactly
            assert_eq!(
                ip.declared_len.checked_add(ip.trailing_bytes.len()),
                Some(frame.payload.len())
            );
            if let Some(transport) = ip.transport {
                assert!(!ip.fragmented);
                assert_eq!(
                    transport
                        .payload_offset
                        .checked_add(transport.payload.len())
                        .and_then(|end| end.checked_add(transport.trailing_bytes.len())),
                    Some(ip.declared_len)
                );
                if matches!(transport.header, TransportHeader::Tcp { .. }) {
                    assert_eq!(transport.trailing_bytes.len(), 0);
                }
                if let Some(decoding) = passive::dns::udp_message(ip) {
                    assert_eq!(transport.header, TransportHeader::Udp);
                    assert!(transport.ports.0 == 53 || transport.ports.1 == 53);
                    match decoding {
                        DnsDecoding::Decoded { message } => {
                            assert!(
                                message
                                    .questions
                                    .iter()
                                    .all(|question| { question.name.wire().len() <= 255 })
                            );
                            assert!(message.records.iter().all(|record| {
                                record
                                    .rdata
                                    .offset
                                    .checked_add(record.rdata.length)
                                    .is_some_and(|end| end <= transport.payload.len())
                            }));
                        }
                        DnsDecoding::Unresolved { error } => {
                            assert!(error.offset <= transport.payload.len());
                        }
                    }
                }
            }
        }
    }
});
