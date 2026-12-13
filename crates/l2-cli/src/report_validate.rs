//! Use the same quality checks for single reports and sensor aggregation
use crate::{aggregate, input, output};
use std::{error::Error, io::Write, path::Path};

pub fn run(path: &Path, output: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let report = aggregate::read(input::regular_no_follow(path)?, "report")?;
    output::write_json(&report, output, output::MAX_SURVEY_JSON_BYTES)?;
    Ok(())
}
