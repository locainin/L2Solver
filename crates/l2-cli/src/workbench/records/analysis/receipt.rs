use super::{CountSourceReceipt, InputDescriptor, RejectedInput};
use l2_workbench::protocol::{
    self, RecordAssemblyOutcome, RecordError, RecordLimits, RecordParseReport,
};
use serde::Serialize;
use std::{
    error::Error,
    io::{self, Write},
};

#[derive(Debug, Serialize)]
struct InputReceipt<'a> {
    input_index: usize,
    input_node: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    frame_index: Option<usize>,
    input_length: usize,
    input_sha256: &'a str,
    count_source: Option<&'a CountSourceReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parse: Option<&'a RecordParseReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parse_error: Option<String>,
}

#[derive(Serialize)]
struct RecordsReceipt<'a> {
    /// Single-input compatibility fields remain populated for existing consumers
    input_node: Option<u64>,
    input_length: Option<usize>,
    input_sha256: Option<&'a str>,
    parse: Option<&'a RecordParseReport>,
    inputs: Vec<InputReceipt<'a>>,
    /// Maps each compact assembly input position to its ordered receipt input slot
    assembly_input_indexes: &'a [usize],
    assembly: protocol::RecordAssemblyReport<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    assembly_complete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rejected_input_count: Option<usize>,
    interpretation: &'static str,
}

pub(super) fn serialize_receipt(
    descriptors: &[InputDescriptor],
    parses: &[Option<RecordParseReport>],
    rejected_inputs: &[RejectedInput],
    assembly_input_indexes: &[usize],
    assembly: &RecordAssemblyOutcome,
    limits: RecordLimits,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let single_input = descriptors.len() == 1 && parses.len() == 1;
    let input_receipt_storage = std::mem::size_of::<InputReceipt<'_>>()
        .checked_mul(descriptors.len())
        .ok_or(RecordError::ReportTooLarge {
            bytes: usize::MAX,
            maximum: limits.max_report_bytes,
        })?;
    let report_storage = assembly
        .report_bytes()
        .checked_add(input_receipt_storage)
        .ok_or(RecordError::ReportTooLarge {
            bytes: usize::MAX,
            maximum: limits.max_report_bytes,
        })?;
    if report_storage > limits.max_report_bytes {
        return Err(RecordError::ReportTooLarge {
            bytes: report_storage,
            maximum: limits.max_report_bytes,
        }
        .into());
    }

    if assembly_input_indexes.len() != assembly.report().input_count
        || assembly_input_indexes
            .iter()
            .any(|input_index| *input_index >= descriptors.len())
    {
        return Err(RecordError::InvalidReport.into());
    }
    let input_receipts = build_input_receipts(descriptors, parses, rejected_inputs, single_input)?;
    let single_descriptor = single_input.then(|| descriptors.first()).flatten();
    let single_parse = single_input
        .then(|| parses.first().and_then(Option::as_ref))
        .flatten();
    let receipt = RecordsReceipt {
        input_node: single_descriptor.map(|input| input.node),
        input_length: single_descriptor.map(|input| input.input_length),
        input_sha256: single_descriptor.map(|input| input.input_sha256.as_str()),
        parse: single_parse,
        inputs: input_receipts,
        assembly_input_indexes,
        assembly: assembly.report(),
        assembly_complete: (!rejected_inputs.is_empty()).then_some(false),
        rejected_input_count: (!rejected_inputs.is_empty()).then_some(rejected_inputs.len()),
        interpretation: "caller_supplied_record_schema",
    };

    encode(&receipt, report_storage, limits)
}

pub(super) fn encode(
    receipt: &impl Serialize,
    report_storage: usize,
    limits: RecordLimits,
) -> Result<Vec<u8>, Box<dyn Error>> {
    if report_storage > limits.max_report_bytes {
        return Err(RecordError::ReportTooLarge {
            bytes: report_storage,
            maximum: limits.max_report_bytes,
        }
        .into());
    }
    // Stream directly into a bounded fallible Vec in a single serialization pass
    let mut writer = BoundedReceiptWriter::new(limits.max_report_bytes - report_storage);
    if let Err(error) = serde_json::to_writer(&mut writer, receipt) {
        if writer.allocation_failed {
            return Err(RecordError::AllocationFailed.into());
        }
        if writer.counter.exceeded() {
            let attempted_report_bytes = report_storage.saturating_add(writer.counter.attempted());
            return Err(RecordError::ReportTooLarge {
                bytes: attempted_report_bytes,
                maximum: limits.max_report_bytes,
            }
            .into());
        }
        return Err(error.into());
    }
    debug_assert_eq!(writer.bytes.len(), writer.counter.written());
    Ok(writer.bytes)
}

struct BoundedReceiptWriter {
    counter: crate::io_writers::BoundedCounter,
    bytes: Vec<u8>,
    allocation_failed: bool,
}

impl BoundedReceiptWriter {
    const fn new(limit: usize) -> Self {
        Self {
            counter: crate::io_writers::BoundedCounter::new(limit, "record receipt"),
            bytes: Vec::new(),
            allocation_failed: false,
        }
    }
}

impl Write for BoundedReceiptWriter {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        self.counter.write_all(chunk)?;
        if self.bytes.try_reserve(chunk.len()).is_err() {
            self.allocation_failed = true;
            return Err(io::Error::other("record receipt allocation failed"));
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn build_input_receipts<'a>(
    descriptors: &'a [InputDescriptor],
    parses: &'a [Option<RecordParseReport>],
    rejected_inputs: &[RejectedInput],
    single_input: bool,
) -> Result<Vec<InputReceipt<'a>>, RecordError> {
    if descriptors.len() != parses.len() {
        return Err(RecordError::InvalidReport);
    }
    let mut receipts = Vec::new();
    receipts
        .try_reserve_exact(descriptors.len())
        .map_err(|_| RecordError::AllocationFailed)?;
    let mut rejected = rejected_inputs.iter().peekable();
    for (input_index, (input, parse)) in descriptors.iter().zip(parses).enumerate() {
        if rejected
            .peek()
            .is_some_and(|item| item.input_index < input_index)
        {
            return Err(RecordError::InvalidReport);
        }
        // Multiple logical inputs may share one run node. Verify the rejected
        // ordinal against its expanded descriptor before committing the receipt
        let parse_error =
            if let Some(item) = rejected.next_if(|item| item.input_index == input_index) {
                if item.input_node_id != input.node || parse.is_some() {
                    return Err(RecordError::InvalidReport);
                }
                Some(format!("{:?}", item.error))
            } else {
                None
            };
        receipts.push(InputReceipt {
            input_index,
            input_node: input.node,
            frame_index: input.frame_index,
            input_length: input.input_length,
            input_sha256: &input.input_sha256,
            count_source: input.count_source.as_ref(),
            parse: (!single_input).then_some(parse.as_ref()).flatten(),
            parse_error,
        });
    }
    if rejected.next().is_some() {
        return Err(RecordError::InvalidReport);
    }
    Ok(receipts)
}
