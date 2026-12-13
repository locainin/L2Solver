//! Radio measurements stay separate from advertised operating channels

use super::Bin;
use wifi_radiotap::RadiotapFields;

impl Bin {
    pub(super) fn measure(&mut self, key: &'static str, value: u16) {
        *self.measurements.entry((key, value)).or_default() += 1;
    }

    pub(super) fn measure_radio(&mut self, fields: &RadiotapFields) {
        if let Some(signal) = fields.signal_dbm() {
            self.signal.add(signal);
            self.count(signal_bucket(signal));
        }
        if let Some(noise) = fields.noise_dbm() {
            self.noise.add(noise);
        }
        if let Some(rate @ 1..=127) = fields.rate_500kbps() {
            self.rate.add(rate);
        }
        if let Some(channel) = fields.channel() {
            let mhz = channel.frequency_mhz();
            if let Some(number) = channel_number(mhz) {
                self.measure("frequency_mhz", mhz);
                self.measure("radio_channel", number);
            } else {
                self.count("unmapped_frequency");
            }
        }
    }
}

// Restrict output to the same frequency grids as the passive survey
const fn channel_number(mhz: u16) -> Option<u16> {
    let offset = match mhz {
        2484 => return Some(14),
        5935 => return Some(2),
        2412..=2472 => mhz - 2407,
        5005..=5895 => mhz - 5000,
        5955..=7115 => mhz - 5950,
        _ => return None,
    };
    if offset % 5 == 0 {
        Some(offset / 5)
    } else {
        None
    }
}

const fn signal_bucket(signal: i8) -> &'static str {
    match signal {
        ..=-81 => "signal_lt_m80",
        -80..=-61 => "signal_m80_to_m61",
        -60..=-41 => "signal_m60_to_m41",
        _ => "signal_ge_m40",
    }
}
