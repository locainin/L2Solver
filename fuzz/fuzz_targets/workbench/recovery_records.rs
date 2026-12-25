use super::support::{fail, require};
use l2_workbench::protocol::{
    self, ByteField, ByteOrder, IntegerField, RecordCount, RecordDiscoveryLimits,
    RecordLengthMeaning, RecordLimits, RecordSchema, RecordSchemaDiscoverySpace,
    RecordSchemaProposalLimits,
};
use l2solver_fuzz::support::byte_at;

const MAX_RECORD_INPUT_BYTES: usize = 272;
const MAX_RECORDS: usize = 8;

pub(super) fn exercise(input: &[u8]) {
    let limits = record_limits(input.len());
    let (messages, stream, expected_payload) = generated_record_inputs(input);
    exercise_generated_record_proposal(&messages, limits);
    exercise_generated_record_discovery(&messages, limits);
    exercise_arbitrary_record_schema(input, limits);
    exercise_strict_record_assembly(&stream, &expected_payload, limits);
}

fn generated_record_inputs(input: &[u8]) -> ([Vec<u8>; 3], Vec<u8>, Vec<u8>) {
    let identifier = byte_at(input, 0);
    let mut messages = std::array::from_fn::<_, 3, _>(|_| Vec::new());
    let mut stream = Vec::new();
    let mut expected_payload = Vec::new();
    for (ordinal, message) in messages.iter_mut().enumerate() {
        let start = ordinal.saturating_mul(8);
        let desired_length = usize::from(byte_at(input, start) % 4);
        let payload = input
            .get(start..)
            .and_then(|tail| tail.get(..desired_length))
            .unwrap_or_default();
        let Ok(sequence) = u8::try_from(ordinal) else {
            fail();
        };
        let Ok(length) = u8::try_from(payload.len()) else {
            fail();
        };
        message.extend_from_slice(&[identifier, sequence, length]);
        message.extend_from_slice(payload);
        stream.extend_from_slice(message);
        expected_payload.extend_from_slice(payload);
    }
    (messages, stream, expected_payload)
}

fn exercise_generated_record_proposal(messages: &[Vec<u8>; 3], limits: RecordLimits) {
    let Some((first, rest)) = messages.split_first() else {
        return;
    };
    let Some((second, held_out_messages)) = rest.split_first() else {
        return;
    };
    let Some(held_out) = held_out_messages.first() else {
        return;
    };
    let training = [first.as_slice(), second.as_slice()];
    let held_out = [held_out.as_slice()];
    let proposal_limits = proposal_limits(limits);
    let Ok(first_report) =
        protocol::propose_record_schema_space(&training, &held_out, proposal_limits)
    else {
        return;
    };
    let Ok(second_report) =
        protocol::propose_record_schema_space(&training, &held_out, proposal_limits)
    else {
        return;
    };
    require(first_report == second_report);
    require(first_report.training_message_count == training.len());
    require(first_report.held_out_message_count == held_out.len());
    // Work limits cap examined work, not the size of omitted search domains
    require(
        first_report.examined_field_checks
            <= proposal_limits
                .max_field_checks_per_domain
                .saturating_mul(2),
    );
    require(first_report.examined_pair_checks <= proposal_limits.max_pair_checks);
    require(first_report.examined_length_checks <= proposal_limits.max_length_checks);
    require(
        first_report.omitted_schema_combinations
            == first_report
                .candidate_combinations
                .map(|count| count.saturating_sub(proposal_limits.discovery.max_candidates)),
    );
    require(
        first_report.search_exhaustive_within_plan
            == (first_report.omitted_field_checks == 0
                && first_report.omitted_pair_checks == 0
                && first_report.omitted_length_checks == 0
                && first_report.omitted_schema_combinations == Some(0)),
    );
    if let Some(space) = first_report.candidate_space.as_ref() {
        let discovery_limits = proposal_limits.discovery;
        if let Ok(discovery) =
            protocol::discover_record_schemas(&training, &held_out, space, discovery_limits)
        {
            check_record_discovery(&discovery, discovery_limits);
        }
    }
}

fn exercise_generated_record_discovery(messages: &[Vec<u8>; 3], limits: RecordLimits) {
    let Some((first, rest)) = messages.split_first() else {
        return;
    };
    let Some((second, held_out_messages)) = rest.split_first() else {
        return;
    };
    let Some(held_out) = held_out_messages.first() else {
        return;
    };
    let training = [first.as_slice(), second.as_slice()];
    let held_out = [held_out.as_slice()];
    let space = generated_discovery_space();
    let discovery_limits = RecordDiscoveryLimits {
        max_candidates: 8,
        max_messages: 3,
        max_survivors: 4,
        max_falsifications: 4,
        record_limits: limits,
    };
    let Ok(first_report) =
        protocol::discover_record_schemas(&training, &held_out, &space, discovery_limits)
    else {
        return;
    };
    let Ok(second_report) =
        protocol::discover_record_schemas(&training, &held_out, &space, discovery_limits)
    else {
        return;
    };
    require(first_report == second_report);
    check_record_discovery(&first_report, discovery_limits);
}

fn generated_discovery_space() -> RecordSchemaDiscoverySpace {
    RecordSchemaDiscoverySpace {
        records_offsets: vec![0],
        counts: vec![RecordCount::UntilEnd],
        identifier_fields: vec![ByteField {
            offset: 0,
            width: 1,
        }],
        sequence_fields: vec![IntegerField {
            offset: 1,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        }],
        length_fields: vec![IntegerField {
            offset: 2,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        }],
        data_offsets: vec![3],
        length_meanings: vec![RecordLengthMeaning::PayloadBytes],
        sequence_base: 0,
    }
}

fn check_record_discovery(
    report: &l2_workbench::protocol::RecordSchemaDiscoveryReport,
    limits: RecordDiscoveryLimits,
) {
    require(report.examined_combinations <= limits.max_candidates);
    require(report.surviving.len() <= limits.max_survivors);
    require(report.falsifications.len() <= limits.max_falsifications);
    require(report.omitted_survivors <= report.examined_combinations);
    require(report.falsified_count <= report.examined_combinations);
    require(report.falsifications.len() <= report.falsified_count);
    require(report.omitted_falsification_examples <= report.falsified_count);
    if let Some(total) = report.candidate_combinations {
        require(report.examined_combinations <= total);
        require(report.unexamined_combinations == total.checked_sub(report.examined_combinations));
    }
    require(report.search_exhaustive_within_plan == (report.unexamined_combinations == Some(0)));
    require(
        report.report_details_complete
            == (report.omitted_survivors == 0 && report.omitted_falsification_examples == 0),
    );
    for hypothesis in &report.surviving {
        require(hypothesis.training_message_count <= limits.max_messages);
        require(hypothesis.held_out_message_count <= limits.max_messages);
    }
}

fn exercise_arbitrary_record_schema(input: &[u8], limits: RecordLimits) {
    let width = match byte_at(input, 0) % 4 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let schema = RecordSchema {
        records_offset: usize::from(byte_at(input, 1) % 8),
        count: if byte_at(input, 2) & 1 == 0 {
            RecordCount::UntilEnd
        } else {
            RecordCount::Exact {
                records: u64::from(byte_at(input, 3) % 8),
            }
        },
        identifier: ByteField {
            offset: usize::from(byte_at(input, 4) % 8),
            width: usize::from(byte_at(input, 5) % 4).saturating_add(1),
        },
        sequence: IntegerField {
            offset: usize::from(byte_at(input, 6) % 8),
            width,
            byte_order: if byte_at(input, 7) & 1 == 0 {
                ByteOrder::BigEndian
            } else {
                ByteOrder::LittleEndian
            },
        },
        length: IntegerField {
            offset: usize::from(byte_at(input, 8) % 8),
            width,
            byte_order: if byte_at(input, 9) & 1 == 0 {
                ByteOrder::BigEndian
            } else {
                ByteOrder::LittleEndian
            },
        },
        data_offset: usize::from(byte_at(input, 10) % 16),
        length_meaning: match byte_at(input, 11) % 3 {
            0 => RecordLengthMeaning::PayloadBytes,
            1 => RecordLengthMeaning::WholeRecord,
            _ => RecordLengthMeaning::BytesAfterLengthField,
        },
        sequence_base: u64::from(byte_at(input, 12)),
        terminal_sequence: (byte_at(input, 13) & 1 == 0).then_some(u64::from(byte_at(input, 14))),
    };

    let Ok(first) = protocol::parse_records_with_limits(input, &schema, limits) else {
        return;
    };
    let Ok(second) = protocol::parse_records_with_limits(input, &schema, limits) else {
        return;
    };
    require(first == second);
    check_record_parse(input, &schema, &first);
    if let Ok(assembly) = protocol::assemble_record_groups(input, &first, limits) {
        let Ok(repeated) = protocol::assemble_record_groups(input, &first, limits) else {
            return;
        };
        require(assembly == repeated);
        check_record_assembly(&assembly.report(), &[input]);
    }
}

fn exercise_strict_record_assembly(stream: &[u8], expected_payload: &[u8], limits: RecordLimits) {
    let schema = RecordSchema {
        records_offset: 0,
        count: RecordCount::UntilEnd,
        identifier: ByteField {
            offset: 0,
            width: 1,
        },
        sequence: IntegerField {
            offset: 1,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        length: IntegerField {
            offset: 2,
            width: 1,
            byte_order: ByteOrder::BigEndian,
        },
        data_offset: 3,
        length_meaning: RecordLengthMeaning::PayloadBytes,
        sequence_base: 0,
        terminal_sequence: Some(2),
    };
    let Ok(parsed) = protocol::parse_records_with_limits(stream, &schema, limits) else {
        return;
    };
    check_record_parse(stream, &schema, &parsed);
    let Ok(assembly) = protocol::assemble_record_groups(stream, &parsed, limits) else {
        return;
    };
    let Ok(repeated) = protocol::assemble_record_groups(stream, &parsed, limits) else {
        return;
    };
    require(assembly == repeated);
    let report = assembly.report();
    check_record_assembly(&report, &[stream]);
    require(report.input_count == 1);
    require(report.output_bytes == expected_payload.len());
    let Some(group) = report.groups.first() else {
        fail();
    };
    require(group.receipt().complete);
    require(group.bytes() == Some(expected_payload));
}

fn check_record_parse(
    input: &[u8],
    schema: &RecordSchema,
    report: &l2_workbench::protocol::RecordParseReport,
) {
    require(report.schema() == schema);
    require(report.input_length() == input.len());
    require(report.input_sha256() == l2_workbench::sha256(input));
    require(report.records().len() <= MAX_RECORDS);
    let mut previous_end = schema.records_offset;
    for (index, record) in report.records().iter().enumerate() {
        require(record.index == index);
        require(record.record.start == previous_end);
        require(record.record.start <= record.record.end);
        require(record.record.end <= input.len());
        require(record.payload.start >= record.record.start);
        require(record.payload.start <= record.payload.end);
        require(record.payload.end <= record.record.end);
        require(record.identifier.len() <= schema.identifier.width);
        previous_end = record.record.end;
    }
    require(previous_end == input.len());
}

fn check_record_assembly(
    report: &l2_workbench::protocol::RecordAssemblyReport<'_>,
    sources: &[&[u8]],
) {
    require(report.input_count == sources.len());
    require(report.output_bytes <= MAX_RECORD_INPUT_BYTES);
    for group in report.groups {
        require(group.candidate_bytes().len() <= MAX_RECORD_INPUT_BYTES);
        for part in &group.receipt().parts {
            let Some(source) = sources.get(part.input_index) else {
                fail();
            };
            require(part.input.start <= part.input.end);
            require(part.input.end <= source.len());
            require(part.output.start <= part.output.end);
            require(part.output.end <= group.candidate_bytes().len());
            let source_payload = source.get(part.input.start..part.input.end);
            let output_payload = group
                .candidate_bytes()
                .get(part.output.start..part.output.end);
            require(source_payload == output_payload);
        }
    }
}

fn record_limits(input_length: usize) -> RecordLimits {
    let input_limit = input_length
        .saturating_add(16)
        .clamp(16, MAX_RECORD_INPUT_BYTES);
    RecordLimits {
        max_input_bytes: input_limit,
        max_records: MAX_RECORDS,
        max_identifier_bytes: 4,
        max_report_bytes: 4_096,
        max_groups: 4,
        max_output_bytes: input_limit,
        max_issue_examples: 4,
    }
}

const fn proposal_limits(record_limits: RecordLimits) -> RecordSchemaProposalLimits {
    RecordSchemaProposalLimits {
        discovery: RecordDiscoveryLimits {
            max_candidates: 8,
            max_messages: 3,
            max_survivors: 4,
            max_falsifications: 4,
            record_limits,
        },
        max_field_offset: 8,
        max_field_checks_per_domain: 32,
        max_pair_checks: 32,
        max_length_checks: 32,
    }
}
