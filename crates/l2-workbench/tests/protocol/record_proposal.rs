mod budgets;
mod repeated;
mod schemas;

use crate::support::TestResult;
use l2_workbench::protocol::{
    ByteField, ByteOrder, IntegerField, RecordCount, RecordDiscoveryLimits, RecordLengthMeaning,
    RecordLimits, RecordSchema, RecordSchemaDiscoveryReport, RecordSchemaDiscoverySpace,
    RecordSchemaProposalLimits,
};

fn proposal_limits(max_candidates: usize) -> RecordSchemaProposalLimits {
    RecordSchemaProposalLimits {
        discovery: RecordDiscoveryLimits {
            max_candidates,
            max_messages: 32,
            max_survivors: max_candidates,
            max_falsifications: max_candidates,
            record_limits: RecordLimits::default(),
        },
        max_field_offset: 16,
        max_field_checks_per_domain: 2_000,
        max_pair_checks: 20_000,
        max_length_checks: 20_000,
    }
}

fn offset_limits(max_survivors: usize) -> RecordSchemaProposalLimits {
    RecordSchemaProposalLimits {
        discovery: RecordDiscoveryLimits {
            max_survivors,
            ..proposal_limits(512).discovery
        },
        max_field_offset: 10,
        max_field_checks_per_domain: 512,
        max_pair_checks: 512,
        max_length_checks: 512,
    }
}

const fn payload_schema(
    id: (usize, usize),
    seq: (usize, usize, ByteOrder),
    len: (usize, usize, ByteOrder),
    data_offset: usize,
) -> RecordSchema {
    RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: id.0,
            width: id.1,
        },
        sequence: IntegerField {
            offset: seq.0,
            width: seq.1,
            byte_order: seq.2,
        },
        length: IntegerField {
            offset: len.0,
            width: len.1,
            byte_order: len.2,
        },
        data_offset,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: None,
    }
}

const fn expected_schema() -> RecordSchema {
    payload_schema(
        (0, 3),
        (3, 2, ByteOrder::LittleEndian),
        (5, 4, ByteOrder::BigEndian),
        9,
    )
}

const fn repeated_expected_schema() -> RecordSchema {
    payload_schema(
        (0, 2),
        (2, 2, ByteOrder::LittleEndian),
        (4, 4, ByteOrder::BigEndian),
        8,
    )
}

const fn bounded_search_schema() -> RecordSchema {
    payload_schema(
        (3, 2),
        (5, 2, ByteOrder::BigEndian),
        (7, 2, ByteOrder::LittleEndian),
        9,
    )
}

fn assert_space_contains(space: &RecordSchemaDiscoverySpace, expected: &RecordSchema) {
    assert!(space.identifier_fields.contains(&expected.identifier));
    assert!(space.sequence_fields.contains(&expected.sequence));
    assert!(space.length_fields.contains(&expected.length));
    assert!(space.data_offsets.contains(&expected.data_offset));
    assert!(space.length_meanings.contains(&expected.length_meaning));
}

fn has_survivor(discovery: Option<&RecordSchemaDiscoveryReport>, expected: &RecordSchema) -> bool {
    discovery.is_some_and(|d| d.surviving.iter().any(|h| h.schema == *expected))
}

fn slices(owned: &[Vec<u8>]) -> Vec<&[u8]> {
    owned.iter().map(Vec::as_slice).collect()
}

fn record(identifier: &[u8], sequence: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(identifier.len() + 6 + payload.len());
    out.extend_from_slice(identifier);
    out.extend_from_slice(&sequence.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(payload);
    out
}

fn source_prefixed_record(sequence: u16, payload: &[u8]) -> Vec<u8> {
    [&[0x7a][..], &record(b"OBJ", sequence, payload)].concat()
}

fn four_byte_header_message(first_seq: u32, marker: u8) -> Vec<u8> {
    let make = |seq: u32, base: u8, extra: usize| {
        let payload = vec![base.wrapping_add(marker); extra + usize::from(marker)];
        let mut out = Vec::with_capacity(12 + payload.len());
        out.extend_from_slice(b"DATA");
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(
            &u32::try_from(payload.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&payload);
        out
    };
    [make(first_seq, 0xa0, 24), make(first_seq + 1, 0xb0, 32)].concat()
}

fn source_framed_record(sequence: u16, payload: &[u8]) -> TestResult<Vec<u8>> {
    let enc_len = u16::try_from(payload.len().checked_add(1).ok_or("len overflow")?)?;
    let mut body = vec![0x2d, b'I', b'D'];
    body.extend_from_slice(&sequence.to_be_bytes());
    body.extend_from_slice(&enc_len.to_le_bytes());
    body.push(0x6e);
    body.extend_from_slice(payload);
    let mut out = u16::try_from(body.len())?.to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

fn gap_record(id: [u8; 2], seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + payload.len());
    out.extend_from_slice(&id);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(payload.len())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    out.push(0x5a);
    out.extend_from_slice(payload);
    out
}

fn interleaved_search_message(id: [u8; 2], seq: u16, payload_len: usize) -> Vec<u8> {
    let mut msg = Vec::with_capacity(9 + payload_len);
    msg.extend_from_slice(
        &u16::try_from(7 + payload_len)
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    msg.push(0xd7);
    msg.extend_from_slice(&id);
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(&u16::try_from(payload_len).unwrap_or(u16::MAX).to_le_bytes());
    msg.resize(9 + payload_len, b'x');
    msg
}

fn projected_candidate_count(space: &RecordSchemaDiscoverySpace) -> Option<usize> {
    [
        space.records_offsets.len(),
        space.counts.len(),
        space.identifier_fields.len(),
        space.sequence_fields.len(),
        space.length_fields.len(),
        space.data_offsets.len(),
        space.length_meanings.len(),
    ]
    .into_iter()
    .try_fold(1_usize, usize::checked_mul)
}
