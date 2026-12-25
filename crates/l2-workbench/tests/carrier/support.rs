use super::TestResult;
use l2_workbench::{
    carrier::{
        Ambiguity, CarrierError, ClockSample, CompositionEncoding as Enc,
        CompositionField as CField, CompositionOutcome, CompositionPart, CompositionRecipe, Field,
        FieldWidth::{self, One},
        LengthArithmetic,
        NumericByteOrder::{self, BigEndian as Be},
        Report, Rule, Sample, SourceReader, Value, compose, derive_composed, extract,
    },
    derivation::{Constraint, Operation, Recipe},
    evidence::{ByteMapping, SourceRange},
    hypothesis::{Family, SearchPlan},
    measurement::Clock,
};
use std::{
    cell::Cell,
    fs::File,
    io::{self, Cursor, Read, Seek, SeekFrom, Write},
    rc::Rc,
};

pub(super) const CHUNK_BYTES: usize = 64 * 1024;

pub(super) struct ReadTrackingCursor {
    cursor: Cursor<Vec<u8>>,
    largest: Rc<Cell<usize>>,
    read: Rc<Cell<usize>>,
}

impl ReadTrackingCursor {
    pub(super) fn new(bytes: Vec<u8>) -> (Self, Rc<Cell<usize>>, Rc<Cell<usize>>) {
        let (largest, read) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        let tracker = Self {
            cursor: Cursor::new(bytes),
            largest: Rc::clone(&largest),
            read: Rc::clone(&read),
        };
        (tracker, largest, read)
    }
}

impl Read for ReadTrackingCursor {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.largest.set(self.largest.get().max(output.len()));
        let count = self.cursor.read(output)?;
        self.read.set(self.read.get() + count);
        Ok(count)
    }
}

impl Seek for ReadTrackingCursor {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.cursor.seek(position)
    }
}

pub(super) fn at<T>(items: &[T], index: usize) -> TestResult<&T> {
    items
        .get(index)
        .ok_or_else(|| io::Error::other("missing expected test item").into())
}

pub(super) fn byte_mapping(
    src: &str,
    offset: usize,
    pkt: u64,
    src_off: u64,
    len: u64,
) -> ByteMapping {
    ByteMapping {
        offset,
        range: SourceRange {
            source: src.to_owned(),
            packet: Some(pkt),
            offset: src_off,
            length: len,
        },
    }
}

pub(super) fn verified_source(bytes: Vec<u8>) -> TestResult<SourceReader> {
    let id = format!("sha256:{}", l2_workbench::sha256(&bytes));
    let len = u64::try_from(bytes.len())?;
    Ok(SourceReader::verify(id, len, Cursor::new(bytes))?)
}

pub(super) fn mapping(source: &SourceReader, packet: u64, offset: u64, length: u64) -> ByteMapping {
    byte_mapping(source.id(), 0, packet, offset, length)
}

pub(super) const fn sample<'a>(
    id: u64,
    event_id: &'a str,
    sequence: u64,
    length: usize,
    mappings: &'a [ByteMapping],
) -> Sample<'a> {
    Sample {
        id,
        event_id: Some(event_id),
        sequence: Some(sequence),
        length,
        mappings,
        time: None,
        ambiguity: Ambiguity::None,
    }
}

pub(super) fn extract_one(
    source: &mut SourceReader,
    item: Sample<'_>,
    rules: &[Rule],
) -> Result<Report, CarrierError> {
    extract(std::slice::from_mut(source), &[item], rules)
}

pub(super) fn extract_single(
    bytes: &[u8],
    packet: u64,
    id: u64,
    rules: &[Rule],
) -> TestResult<Report> {
    let mut source = verified_source(bytes.to_vec())?;
    let maps = [mapping(&source, packet, 0, u64::try_from(bytes.len())?)];
    Ok(extract_one(
        &mut source,
        sample(id, "event", 1, bytes.len(), &maps),
        rules,
    )?)
}

pub(super) const fn field(offset: usize, width: FieldWidth, byte_order: NumericByteOrder) -> Field {
    Field {
        offset,
        width,
        byte_order,
    }
}

pub(super) const fn part(
    sample_ids: Vec<u64>,
    rule: Rule,
    component_index: Option<usize>,
    field: CField,
    encoding: Enc,
) -> CompositionPart {
    CompositionPart {
        sample_ids,
        rule,
        component_index,
        field,
        encoding,
    }
}

pub(super) fn bytes_part(id: u64) -> CompositionPart {
    part(vec![id], Rule::Bytes, None, CField::Bytes, Enc::Bytes)
}

pub(super) const fn unsigned_enc(width: FieldWidth, byte_order: NumericByteOrder) -> Enc {
    Enc::Unsigned { width, byte_order }
}

pub(super) const fn adjusted_len(operation: LengthArithmetic, operand: u64) -> Enc {
    Enc::LengthArithmetic {
        operation,
        operand,
        width: One,
        byte_order: Be,
    }
}

pub(super) fn compose_parts(
    report: &Report,
    parts: Vec<CompositionPart>,
) -> Result<CompositionOutcome, CarrierError> {
    compose(report, &CompositionRecipe { parts })
}

pub(super) fn compose_one(
    report: &Report,
    item: CompositionPart,
) -> Result<CompositionOutcome, CarrierError> {
    compose_parts(report, vec![item])
}

pub(super) fn hex_plan(constraints: Vec<Constraint>, max_candidates: usize) -> SearchPlan {
    SearchPlan {
        families: vec![Family::Hex],
        constraints,
        max_depth: 1,
        max_candidates,
    }
}

pub(super) fn run_step(outcome: &CompositionOutcome, step: Operation) -> TestResult<Vec<u8>> {
    let recipe = Recipe {
        steps: vec![step],
        constraints: Vec::new(),
    };
    Ok(derive_composed(outcome, &recipe)?.derivation.output)
}

pub(super) fn pattern_bytes(length: usize) -> TestResult<Vec<u8>> {
    (0..length)
        .map(|index| u8::try_from(index % 251).map_err(Into::into))
        .collect()
}

pub(super) fn verified_mutable_file_source(bytes: &[u8]) -> TestResult<(SourceReader, File)> {
    let source_id = format!("sha256:{}", l2_workbench::sha256(bytes));
    let mut writable = tempfile::tempfile()?;
    writable.write_all(bytes)?;
    writable.flush()?;
    let len = u64::try_from(bytes.len())?;
    let source = SourceReader::verify(source_id, len, writable.try_clone()?)?;
    Ok((source, writable))
}

pub(super) fn timing_report(left_clock: Clock, right_clock: Clock) -> TestResult<Report> {
    let mut source = verified_source(b"ab".to_vec())?;
    let (m1, m2) = ([mapping(&source, 1, 0, 1)], [mapping(&source, 2, 1, 1)]);
    let mut first = sample(1, "event-a", 1, 1, &m1);
    first.time = Some(ClockSample {
        clock: left_clock,
        ticks: Some(10),
    });
    let mut second = sample(2, "event-a", 2, 1, &m2);
    second.time = Some(ClockSample {
        clock: right_clock,
        ticks: Some(17),
    });
    Ok(extract(
        std::slice::from_mut(&mut source),
        &[first, second],
        &[Rule::Timing],
    )?)
}

pub(super) fn assert_unsigned(report: &Report, rule: &Rule, expected: u64) {
    assert!(report.observations.iter().any(|obs| {
        obs.rule == *rule
            && matches!(obs.value, Some(Value::Unsigned { value }) if value == expected)
    }));
}
