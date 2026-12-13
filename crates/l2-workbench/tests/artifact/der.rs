use std::error::Error;

use l2_workbench::artifact::{self, DerError, DerLimits, DerReport, DerTagClass, FileRange};

type TestResult = Result<(), Box<dyn Error>>;

const fn full(bytes: &[u8]) -> FileRange {
    FileRange {
        offset: 0,
        length: bytes.len(),
    }
}

fn parse_default(bytes: &[u8]) -> Result<DerReport, DerError> {
    artifact::parse_der(bytes, full(bytes), DerLimits::default())
}

fn assert_invalid_der(encoded: &[u8]) {
    assert!(
        matches!(parse_default(encoded), Err(DerError::InvalidDer)),
        "expected invalid DER: {encoded:02x?}"
    );
}

#[test]
fn der_inventories_metadata_source_ranges() -> TestResult {
    let object = [
        0x30, 0x0d, 0x02, 0x01, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x04, 0x03, 0x00, 0xff, 0x11,
    ];
    let input = [[0xa5, 0x5a].as_slice(), &object, &[0x33, 0x44]].concat();
    let boundary = FileRange {
        offset: 2,
        length: object.len(),
    };
    let limits = DerLimits {
        max_value_preview_bytes: 2,
        ..DerLimits::default()
    };
    let report = artifact::parse_der(&input, boundary, limits)?;
    assert_eq!(report.nodes.len(), 4);

    let root = report.nodes.first().ok_or("missing root node")?;
    assert_eq!(
        (
            root.parent_index,
            root.tag.class,
            root.tag.number,
            root.tag.constructed,
            root.encoded_range
        ),
        (None, DerTagClass::Universal, 16, true, boundary)
    );

    let int = report
        .nodes
        .iter()
        .find(|n| n.integer.is_some())
        .ok_or("missing integer")?;
    let meta = int.integer.as_ref().ok_or("missing integer metadata")?;
    assert_eq!(
        (meta.negative, meta.unsigned_value, int.parent_index),
        (false, Some(5), Some(0))
    );

    let oid = report
        .nodes
        .iter()
        .find(|n| n.oid.is_some())
        .ok_or("missing OID")?;
    assert_eq!(oid.oid.as_deref(), Some("1.2.3.4"));

    let octets = report
        .nodes
        .iter()
        .find(|n| n.octet_string.is_some())
        .ok_or("missing octets")?;
    assert_eq!(octets.octet_string.as_ref().map(|m| m.length), Some(3));
    assert_eq!(octets.value_preview, [0x00, 0xff]);
    assert!(octets.preview_truncated());
    Ok(())
}

#[test]
fn der_rejects_noncanonical_and_unsupported_universal_values() {
    for encoded in [
        [0x01, 0x01, 0xff].as_slice(),
        &[0x02, 0x01, 0x7f],
        &[0x13, 0x03, b'A', b' ', b'9'],
        &[0x16, 0x02, b'O', b'K'],
        b"\x17\x0d250101000000Z",
    ] {
        assert!(
            parse_default(encoded).is_ok(),
            "expected valid DER: {encoded:02x?}"
        );
    }

    let invalid: &[&[u8]] = &[
        &[0x04, 0x01, 0x7f, 0x04, 0x01, 0x7f], // trailing second object
        &[0x04, 0x81, 0x01, 0x7f],             // nonminimal length
        &[0x02, 0x02, 0x00, 0x01],             // noncanonical integer
        &[0x30, 0x04, 0x02, 0x02, 0x00, 0x01], // malformed nested child
        &[0x06, 0x02, 0x80, 0x2a],             // noncanonical OID
        &[0x31, 0x05, 0x04, 0x00, 0x02, 0x01, 0x01], // unsorted SET
        &[0x10, 0x00],                         // primitive SEQUENCE
        &[0x09, 0x01, 0xff],
        &[0x09, 0x00],
        &[0x0d, 0x01, 0x2a],
        &[0x0d, 0x01, 0x80],
        &[0x12, 0x02, b'1', b' '],
        &[0x12, 0x01, b'A'],
        &[0x14, 0x01, b'A'],
        &[0x15, 0x01, b'A'],
        &[0x1a, 0x01, b'A'],
        &[0x1a, 0x01, 0x80],
        &[0x1b, 0x01, b'A'],
        &[0x1b, 0x01, 0xff],
        &[0x1e, 0x02, 0x00, b'A'],
        &[0x1e, 0x01, 0x00],
        &[0x07, 0x00],
        &[0x08, 0x00],
        &[0x0b, 0x00],
        &[0x0e, 0x00],
        &[0x0f, 0x00],
        &[0x19, 0x01, b'A'],
        &[0x1c, 0x01, b'A'],
        &[0x1f, 0x1f, 0x00],
        &[0x28, 0x00],
        &[0x2b, 0x00],
        &[0x3d, 0x00],
        &[0x21, 0x01, 0xff],
        &[0x11, 0x00],
        &[0x24, 0x00],
        &[0x01, 0x01, 0x01],
        &[0x13, 0x01, b'$'],
    ];
    for encoded in invalid {
        assert_invalid_der(encoded);
    }
}

#[test]
fn der_application_private_values_structural() -> TestResult {
    let values: &[&[u8]] = &[
        &[0x40, 0x01, 0xff],
        &[0x80, 0x01, 0xff],
        &[0xc0, 0x01, 0xff],
        &[0x60, 0x03, 0x02, 0x01, 0x01],
        &[0xa0, 0x03, 0x02, 0x01, 0x01],
        &[0xe0, 0x03, 0x02, 0x01, 0x01],
        &[0x5f, 0x21, 0x01, 0xff],
        &[0x9f, 0x21, 0x01, 0xff],
        &[0xdf, 0x21, 0x01, 0xff],
        &[0x7f, 0x21, 0x03, 0x02, 0x01, 0x01],
        &[0xbf, 0x21, 0x03, 0x02, 0x01, 0x01],
        &[0xff, 0x21, 0x03, 0x02, 0x01, 0x01],
    ];
    for encoded in values {
        let first = *encoded.first().ok_or("missing encoded tag")?;
        let report = parse_default(encoded)?;
        assert_eq!(report.nodes.len(), if first & 0x20 == 0 { 1 } else { 2 });
        let root = report.nodes.first().ok_or("missing tagged root")?;
        assert!(matches!(
            root.tag.class,
            DerTagClass::Application | DerTagClass::ContextSpecific | DerTagClass::Private
        ));
    }
    assert_invalid_der(&[0xa0, 0x02, 0x02, 0x00]);
    Ok(())
}

#[test]
fn der_limits_boundaries_and_caller_overrides() -> TestResult {
    let nested = [0x30, 0x04, 0x30, 0x02, 0x05, 0x00];
    let def = DerLimits::default();
    assert!(matches!(
        artifact::parse_der(
            &nested,
            full(&nested),
            DerLimits {
                max_depth: 1,
                ..def
            }
        ),
        Err(DerError::DepthLimitExceeded { .. })
    ));
    assert!(matches!(
        artifact::parse_der(
            &nested,
            full(&nested),
            DerLimits {
                max_nodes: 2,
                ..def
            }
        ),
        Err(DerError::NodeLimitExceeded { .. })
    ));

    let octets = [0x04, 0x04, 1, 2, 3, 4];
    let report = artifact::parse_der(
        &octets,
        full(&octets),
        DerLimits {
            max_value_preview_bytes: 1,
            ..def
        },
    )?;
    let root = report.nodes.first().ok_or("missing octet root")?;
    assert_eq!(root.value_preview, [1]);
    assert!(root.preview_truncated());

    let single = [0x04, 0x01, 0x7f];
    let report = artifact::parse_der(
        &single,
        full(&single),
        DerLimits {
            max_object_bytes: artifact::MAX_DER_OBJECT_BYTES + 1,
            max_depth: artifact::MAX_DER_DEPTH,
            max_nodes: artifact::MAX_DER_NODES + 1,
            max_value_preview_bytes: artifact::MAX_DER_VALUE_PREVIEW_BYTES + 1,
        },
    )?;
    assert_eq!(report.nodes.len(), 1);
    assert_eq!(
        report.nodes.first().ok_or("missing root")?.value_preview,
        [0x7f]
    );

    let null = [0x05, 0x00];
    assert!(matches!(
        artifact::parse_der(
            &null,
            FileRange {
                offset: 1,
                length: 2
            },
            def
        ),
        Err(DerError::InvalidBoundary { .. })
    ));
    assert!(matches!(
        artifact::parse_der(
            &null,
            full(&null),
            DerLimits {
                max_object_bytes: 1,
                ..def
            }
        ),
        Err(DerError::ObjectTooLarge { .. })
    ));
    Ok(())
}
