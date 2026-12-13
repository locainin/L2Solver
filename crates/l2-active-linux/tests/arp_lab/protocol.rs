use std::io;

use super::{
    decode_authorization, decode_cleanup_authorization, decode_cleanup_ready, decode_hello,
    decode_report, encode_authorization, encode_cleanup_authorization, encode_cleanup_ready,
    encode_hello, encode_report,
};
use crate::{ArpLabCompletion, ArpLabEvidence, ArpLabReport};

const CHALLENGE: [u8; 16] = [0x5a; 16];

#[test]
fn handshake() -> io::Result<()> {
    assert_eq!(decode_hello(&encode_hello(CHALLENGE))?, CHALLENGE);
    assert_eq!(
        decode_authorization(&encode_authorization(CHALLENGE))?,
        CHALLENGE
    );
    decode_cleanup_ready(&encode_cleanup_ready())?;
    decode_cleanup_authorization(&encode_cleanup_authorization())?;
    Ok(())
}

#[test]
fn reports() -> io::Result<()> {
    let evidence = [
        ArpLabEvidence::RedirectionObserved,
        ArpLabEvidence::NoRedirectionObserved,
        ArpLabEvidence::Incomplete,
    ];
    let completion = [
        ArpLabCompletion::NotStarted,
        ArpLabCompletion::Confirmed,
        ArpLabCompletion::Unconfirmed,
    ];
    for observed in evidence {
        for restoration in completion {
            for cleanup in completion {
                let report = ArpLabReport::new(observed, restoration, cleanup);
                assert_eq!(decode_report(&encode_report(report))?, report);
            }
        }
    }
    Ok(())
}

#[test]
fn malformed() {
    for input in [
        &[][..],
        &[0; 1],
        &[0; 18],
        &[0x40, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        assert!(decode_hello(input).is_err());
        assert!(decode_authorization(input).is_err());
        assert!(decode_cleanup_ready(input).is_err());
        assert!(decode_cleanup_authorization(input).is_err());
        assert!(decode_report(input).is_err());
    }

    for input in [
        [0x43, 1, 3, 0, 0],
        [0x43, 1, 0, 3, 0],
        [0x43, 1, 0, 0, 3],
        [0x43, 2, 0, 0, 0],
    ] {
        assert!(decode_report(&input).is_err());
    }
}
