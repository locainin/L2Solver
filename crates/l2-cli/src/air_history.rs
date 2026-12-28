//! Relative, aggregate wireless history from a saved capture

mod declarations;
mod observation;
mod phy;
mod radio;

use crate::{input, replay_time, source_collection};
use l2_io::{LinkIo, ReplayLink};
use std::{
    collections::BTreeMap,
    error::Error,
    io::{self, Write},
    path::Path,
};

#[derive(Default)]
struct Samples {
    count: u64,
    sum: i128,
}

impl Samples {
    fn add(&mut self, value: impl Into<i128>) {
        self.count += 1;
        self.sum += value.into();
    }

    fn write(&self, name: &str, out: &mut impl Write) -> io::Result<()> {
        write!(out, " {name}_samples={}", self.count)?;
        if self.count != 0 {
            // Round to tenths without losing precision on large captures
            let count = i128::from(self.count);
            let tenths = (self.sum.abs() * 10 + count / 2) / count;
            let sign = if self.sum < 0 && tenths != 0 { "-" } else { "" };
            write!(out, " {name}_mean={sign}{}.{:01}", tenths / 10, tenths % 10)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Bin {
    frames: u64,
    signal: Samples,
    noise: Samples,
    rate: Samples,
    measurements: BTreeMap<(&'static str, u16), u64>,
    declarations: BTreeMap<&'static str, u64>,
    advertisements: u64,
    utilization: Samples,
    // Only fixed report labels can be retained here
    counts: BTreeMap<&'static str, u64>,
}

impl Bin {
    fn count(&mut self, key: &'static str) {
        *self.counts.entry(key).or_default() += 1;
    }

    fn write(&self, previous: Option<&Self>, out: &mut impl Write) -> io::Result<()> {
        write!(out, " frames={}", self.frames)?;
        self.write_samples(out)?;
        write!(out, " advertisements={}", self.advertisements)?;
        for ((label, value), count) in &self.measurements {
            write!(out, " {label}_{value}={count}")?;
        }
        if let Some(before) = previous {
            self.compare(before, out)?;
        }
        for (label, count) in self.counts.iter().chain(&self.declarations) {
            write!(out, " {label}={count}")?;
        }
        writeln!(out)
    }

    fn write_samples(&self, out: &mut impl Write) -> io::Result<()> {
        self.signal.write("signal_dbm", out)?;
        self.noise.write("noise_dbm", out)?;
        self.rate.write("rate_500kbps", out)?;
        self.utilization.write("utilization_255", out)
    }
}

#[derive(Default)]
struct History {
    windows: BTreeMap<i128, Bin>,
    untimed: Bin,
    overflow: Bin,
    first: Option<i128>,
    previous: Option<i128>,
    regressions: u64,
}

impl History {
    fn bin(&mut self, time: Option<i128>, window_ms: u64) -> &mut Bin {
        let Some(time) = time else {
            return &mut self.untimed;
        };
        if self.previous.replace(time).is_some_and(|last| time < last) {
            self.regressions += 1;
        }
        // Earlier timestamps belong in negative windows. Never allocate empty gaps
        let elapsed = time - *self.first.get_or_insert(time);
        let width = i128::from(window_ms);
        let start = elapsed.div_euclid(width * 1_000_000) * width;
        // Keep accepting late samples for retained windows after reaching the cap
        if self.windows.len() == replay_time::MAX_WINDOWS && !self.windows.contains_key(&start) {
            return &mut self.overflow;
        }
        self.windows.entry(start).or_default()
    }

    fn write(&self, window_ms: u64, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "air-history window_ms={window_ms} origin=first_timestamp windows={} missing_timestamps={} timestamp_regressions={} overflow_frames={} counts=nonzero comparison=advertisement_share declarations=observed",
            self.windows.len(),
            self.untimed.frames,
            self.regressions,
            self.overflow.frames
        )?;
        let mut previous = None;
        for (start, bin) in &self.windows {
            write!(out, "start_ms={start}")?;
            bin.write(previous, out)?;
            previous = Some(bin);
        }
        for (label, bin) in [("untimed", &self.untimed), ("overflow", &self.overflow)] {
            if bin.frames > 0 {
                write!(out, "{label}")?;
                bin.write(None, out)?;
            }
        }
        Ok(())
    }
}

/// Report observations without retaining addresses, names or absolute timestamps
/// Return false when the source reports incomplete collection
///
/// # Errors
/// Returns capture, option validation or output errors
pub fn run(
    path: &Path,
    window_ms: u64,
    strict_windows: bool,
    output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    if path == Path::new("-") {
        return Err("air-history requires a saved capture file".into());
    }
    if window_ms == 0 {
        return Err("window must be positive".into());
    }
    let mut link = ReplayLink::new(input::capture(path)?)
        .map_err(|error| input::capture_error(path, error))?;
    let mut history = History::default();
    while let Some(frame) = link
        .recv()
        .map_err(|error| input::capture_error(path, error))?
    {
        let time = frame.metadata().timestamp().map(replay_time::nanoseconds);
        history.bin(time, window_ms).observe(&frame);
    }
    history.write(window_ms, output)?;
    let complete = source_collection::text(link.collection_summary(), output)?;
    Ok(complete && (!strict_windows || history.overflow.frames == 0))
}
