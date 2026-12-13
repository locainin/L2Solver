use flate2::{Compression, write::GzEncoder, write::ZlibEncoder};
use l2_workbench::derivation::{
    Base64Alphabet, Base64Padding, Constraint, ConstraintStatus, DerivationReport, Operation,
    Recipe, StepStatus, run,
};
use std::{error::Error, io::Write};

pub type TestResult = Result<(), Box<dyn Error>>;

pub const ZERO_AES_GCM_CT_TAG: [u8; 32] = [
    0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78,
    0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57, 0xbd, 0xdf,
];

pub const fn recipe(steps: Vec<Operation>) -> Recipe {
    Recipe {
        steps,
        constraints: Vec::new(),
    }
}

pub const fn constrained(steps: Vec<Operation>, constraints: Vec<Constraint>) -> Recipe {
    Recipe { steps, constraints }
}

pub fn run_steps(input: &[u8], steps: Vec<Operation>) -> Result<DerivationReport, Box<dyn Error>> {
    Ok(run(input, &recipe(steps))?)
}

pub fn run_step(input: &[u8], step: Operation) -> Result<DerivationReport, Box<dyn Error>> {
    run_steps(input, vec![step])
}

pub fn run_constraint(
    input: &[u8],
    constraint: Constraint,
) -> Result<DerivationReport, Box<dyn Error>> {
    Ok(run(input, &constrained(Vec::new(), vec![constraint]))?)
}

pub fn step_status(report: &DerivationReport, index: usize) -> Option<&StepStatus> {
    report.steps.get(index).map(|step| &step.status)
}

pub fn constraint_status(report: &DerivationReport, index: usize) -> Option<&ConstraintStatus> {
    report.constraints.get(index).map(|item| &item.status)
}

pub const fn base64_decode(alphabet: Base64Alphabet, padding: Base64Padding) -> Operation {
    Operation::Base64Decode { alphabet, padding }
}

pub fn gzip(input: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(input)?;
    Ok(encoder.finish()?)
}

pub fn zlib(input: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(input)?;
    Ok(encoder.finish()?)
}
