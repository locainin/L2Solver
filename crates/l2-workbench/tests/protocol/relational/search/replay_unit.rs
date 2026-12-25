use super::*;
use crate::{
    artifact::ArtifactValidationFormat,
    derivation::{CounterByteOrder, SeedCounterOrder},
    protocol::{Direction, MessageContext},
};
use std::error::Error;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn minimal_png() -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    let ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
    append_png_chunk(&mut bytes, *b"IHDR", &ihdr)?;
    let idat = [
        0x78, 0x01, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01,
    ];
    append_png_chunk(&mut bytes, *b"IDAT", &idat)?;
    append_png_chunk(&mut bytes, *b"IEND", &[])?;
    Ok(bytes)
}

fn append_png_chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) -> TestResult {
    out.extend_from_slice(&u32::try_from(data.len())?.to_be_bytes());
    out.extend_from_slice(&kind);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(&kind);
    crc_input.extend_from_slice(data);
    let crc = crc32(&crc_input);
    out.extend_from_slice(&crc.to_be_bytes());
    Ok(())
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn base_rule(seed_length: Option<usize>) -> RelationalTransformRule {
    RelationalTransformRule {
        seed_locator: RelationalByteRangeLocator {
            coordinate_basis: RelationalCoordinateBasis::MessageStartV1,
            direction: Direction::FirstToSecond,
            marker_offset: 0,
            marker: vec![0x01],
            value_offset: 1,
            value_length: seed_length,
            declared_length: None,
        },
        payload_locator: RelationalByteRangeLocator {
            coordinate_basis: RelationalCoordinateBasis::MessageStartV1,
            direction: Direction::SecondToFirst,
            marker_offset: 0,
            marker: vec![0x02],
            value_offset: 1,
            value_length: None,
            declared_length: None,
        },
        operation: RelationalOperationTemplate::Sha256CounterXor(RelationalSha256CounterXor {
            initial_counter: 0,
            counter_width: CounterWidth::OneByte,
            counter_byte_order: CounterByteOrder::BigEndian,
            seed_order: SeedCounterOrder::SeedThenCounter,
        }),
        counter_reset: RelationalCounterReset::Continuous,
        parser_scope: RelationalParserScope::EachSession,
        parser_format: ArtifactValidationFormat::Png,
    }
}

fn session_pair<'a>(
    session: u64,
    first_sample: u64,
    seed_msg: &'a [u8],
    payload_msg: &'a [u8],
) -> [RelationalRecordSample<'a>; 2] {
    [
        RelationalRecordSample {
            sample: first_sample,
            context: MessageContext {
                source: "s".to_owned(),
                scope: "t".to_owned(),
                session,
                direction: Direction::FirstToSecond,
            },
            session_order: session,
            bytes: seed_msg,
        },
        RelationalRecordSample {
            sample: first_sample + 1,
            context: MessageContext {
                source: "s".to_owned(),
                scope: "t".to_owned(),
                session,
                direction: Direction::SecondToFirst,
            },
            session_order: session,
            bytes: payload_msg,
        },
    ]
}

#[test]
fn locate_seed_rejects_missing_length_and_over_limit_in_session_eval() -> TestResult {
    let seed_msg = [0x01, 0xaa, 0xbb, 0xcc, 0xdd];
    let payload_msg = [0x02, 0x11, 0x22, 0x33, 0x44];
    let samples = session_pair(1, 1, &seed_msg, &payload_msg);
    let limits = RelationalTransformLimits {
        max_seed_bytes: 2,
        ..RelationalTransformLimits::default()
    };
    let groups = group_sessions(&samples, limits, &mut || Ok(()))?;

    let missing_len_rule = base_rule(None);
    let mut work = 0;
    let split = evaluate_split(
        &samples,
        &groups,
        None,
        &missing_len_rule,
        limits,
        &mut work,
        false,
        SplitHashMode::Always,
    )?;
    assert_eq!(split.fit.status, RelationalFitStatus::Contradicted);
    assert_eq!(
        split
            .fit
            .checks
            .first()
            .and_then(|c| c.falsification.clone()),
        Some(RelationalFalsification::SeedRangeUnavailable)
    );

    let over_limit_rule = base_rule(Some(4));
    let split = evaluate_split(
        &samples,
        &groups,
        None,
        &over_limit_rule,
        limits,
        &mut work,
        false,
        SplitHashMode::Always,
    )?;
    assert_eq!(split.fit.status, RelationalFitStatus::Contradicted);
    assert_eq!(
        split
            .fit
            .checks
            .first()
            .and_then(|c| c.falsification.clone()),
        Some(RelationalFalsification::SeedRangeUnavailable)
    );
    Ok(())
}

#[test]
fn deferred_hashing_skips_all_rejected_and_backfills_when_supported() -> TestResult {
    let seed_a = [0x01, 0x10, 0x20, 0x30, 0x40];
    let seed_b = [0x01, 0x50, 0x60, 0x70, 0x80];
    let bad_payload = [0x02, 0xde, 0xad, 0xbe, 0xef];
    let png = minimal_png()?;
    let encoded_png = derivation::preview_sha256_counter_xor(
        &png,
        seed_b.get(1..).ok_or("missing seed bytes")?,
        0,
        CounterWidth::OneByte,
        CounterByteOrder::BigEndian,
        SeedCounterOrder::SeedThenCounter,
    )
    .map_err(|_| "preview transform failed")?;
    let mut good_payload = vec![0x02];
    good_payload.extend_from_slice(&encoded_png);

    let rule = base_rule(Some(4));
    let limits = RelationalTransformLimits::default();

    // Session 1 alone fails: deferred mode skips hashing
    let only_bad = session_pair(1, 1, &seed_a, &bad_payload).to_vec();
    let groups_bad = group_sessions(&only_bad, limits, &mut || Ok(()))?;
    let mut work = 0;
    let eval_bad = evaluate_split(
        &only_bad,
        &groups_bad,
        None,
        &rule,
        limits,
        &mut work,
        false,
        SplitHashMode::DeferUntilSupported,
    )?;
    assert_eq!(eval_bad.fit.supported_sessions, []);
    assert_eq!(
        eval_bad
            .fit
            .checks
            .first()
            .and_then(|check| check.output_sha256.as_deref()),
        None
    );

    // Session 1 fails, session 2 succeeds: both checks receive exact output_sha256
    let mut mixed = only_bad;
    mixed.extend(session_pair(2, 3, &seed_b, &good_payload));
    let groups_mixed = group_sessions(&mixed, limits, &mut || Ok(()))?;
    let mut work = 0;
    let eval_mixed = evaluate_split(
        &mixed,
        &groups_mixed,
        None,
        &rule,
        limits,
        &mut work,
        false,
        SplitHashMode::DeferUntilSupported,
    )?;
    assert_eq!(eval_mixed.fit.supported_sessions.len(), 1);
    assert!(
        eval_mixed
            .fit
            .checks
            .first()
            .is_some_and(|check| check.output_sha256.is_some())
    );
    assert_eq!(
        eval_mixed
            .fit
            .checks
            .get(1)
            .and_then(|check| check.output_sha256.as_deref()),
        Some(sha256(&png).as_str())
    );
    Ok(())
}
