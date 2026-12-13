//! Count diagnostic JSON without retaining an uncharged output buffer

use crate::serialization::CountWriter;
use serde::Serialize;

pub(in crate::job) const MAX_DIAGNOSTIC_BYTES: usize = 1024 * 1024;

pub(in crate::job) fn encoded_fits<T: Serialize>(value: &T, maximum: usize) -> bool {
    let mut writer = CountWriter::new(maximum);
    serde_json::to_writer(&mut writer, value).is_ok()
}
