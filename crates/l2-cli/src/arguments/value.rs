use super::model::{LiveLimit, OutputFormat, SourceMapping};
use l2_audit::AssessmentProfile;
use std::time::Duration;

const MAX_LIVE_PACKETS: u32 = 10_000;
const MAX_LIVE_DURATION_SECONDS: u64 = 5 * 60;
const INVALID_XOR_HEX: &str = "XOR key must contain only ASCII hexadecimal digits";

#[cfg(feature = "workbench")]
const BYTE_UNITS: &[(&str, u64)] = &[
    ("", 1),
    ("tib", 1_099_511_627_776),
    ("gib", 1_073_741_824),
    ("mib", 1_048_576),
    ("kib", 1_024),
    ("tb", 1_000_000_000_000),
    ("gb", 1_000_000_000),
    ("mb", 1_000_000),
    ("kb", 1_000),
    ("b", 1),
];

#[cfg(feature = "workbench")]
pub(super) fn positive_usize(value: &str) -> Result<usize, String> {
    value
        .parse::<std::num::NonZeroUsize>()
        .map(std::num::NonZeroUsize::get)
        .map_err(|_| String::from("value must be a positive integer"))
}

#[cfg(feature = "workbench")]
pub(super) fn nonzero_jobs(value: &str) -> Result<usize, String> {
    value
        .parse::<std::num::NonZeroUsize>()
        .map(std::num::NonZeroUsize::get)
        .map_err(|_| String::from("worker count must be a positive integer"))
}

#[cfg(feature = "workbench")]
/// Parse a byte count with optional decimal or binary units
///
/// # Errors
/// Returns an error when the count, unit, or multiplication overflows `u64`
pub fn parse_byte_size(value: &str) -> Result<u64, String> {
    let split = value
        .bytes()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(value.len());
    let (digits, unit) = value.split_at(split);
    if digits.is_empty() {
        return Err(String::from("byte size must start with an integer"));
    }

    let count = digits
        .parse::<u64>()
        .map_err(|_| String::from("byte size is too large"))?;
    let multiplier = BYTE_UNITS
        .iter()
        .find_map(|(suffix, multiplier)| suffix.eq_ignore_ascii_case(unit).then_some(*multiplier))
        .ok_or_else(|| String::from("byte size unit must be B, KB/MB/GB/TB, or KiB/MiB/GiB/TiB"))?;
    count
        .checked_mul(multiplier)
        .ok_or_else(|| String::from("byte size is too large"))
}

pub(super) fn compare_format(value: &str) -> Result<OutputFormat, String> {
    match value {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        _ => Err(String::from("format must be text or json")),
    }
}

pub(super) fn capture_packet_index(value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .ok()
        .filter(|&index| index != 0)
        .ok_or_else(|| {
            format!(
                "packet index must be from 1 to {}",
                l2_pcap::ABSOLUTE_MAX_RECORD_COUNT
            )
        })
}

pub(super) fn byte_offset(value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|offset| *offset <= crate::byte_compare::MAX_BYTE_OFFSET)
        .ok_or_else(|| String::from("byte offset must be from 0 to 65535"))
}

pub(super) fn byte_length(value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|length| (1..=crate::byte_compare::MAX_SELECTED_BYTES).contains(length))
        .ok_or_else(|| String::from("byte length must be from 1 to 65535"))
}

/// Decode an even-length ASCII hexadecimal string into raw bytes
///
/// # Errors
/// Returns an error if the length is odd or any byte is not an ASCII hex digit
pub fn decode_hex(value: &str) -> Result<Vec<u8>, &'static str> {
    l2_core::hex::decode_hex(value).map_err(|error| match error {
        l2_core::hex::HexDecodeError::OddLength => {
            "hex input must contain an even number of ASCII hexadecimal digits"
        }
        l2_core::hex::HexDecodeError::InvalidDigit { .. } => "hex input contains an invalid digit",
    })
}

pub(super) fn xor_key(value: &str) -> Result<Vec<u8>, String> {
    if value.is_empty() || !value.len().is_multiple_of(2) {
        return Err(String::from(
            "XOR key must be nonempty even-length hexadecimal",
        ));
    }
    if value.len() > crate::byte_compare::MAX_XOR_KEY_BYTES * 2 {
        return Err(String::from("XOR key must contain at most 256 bytes"));
    }
    decode_hex(value).map_err(|_| String::from(INVALID_XOR_HEX))
}

pub(super) fn profile(value: &str) -> Result<AssessmentProfile, String> {
    match value {
        "opportunistic" => Ok(AssessmentProfile::Opportunistic),
        "standard" => Ok(AssessmentProfile::Standard),
        "full" => Ok(AssessmentProfile::Full),
        _ => Err(String::from(
            "profile must be opportunistic, standard, or full",
        )),
    }
}

pub(super) fn packets(value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .ok()
        .filter(|count| (1..=MAX_LIVE_PACKETS).contains(count))
        .ok_or_else(|| String::from("packet count must be from 1 to 10000"))
}

pub(super) fn duration(value: &str) -> Result<Duration, String> {
    let (digits, multiplier) = if let Some(digits) = value.strip_suffix('s') {
        (digits, 1_u64)
    } else if let Some(digits) = value.strip_suffix('m') {
        (digits, 60_u64)
    } else {
        return Err(String::from("capture duration must use s or m"));
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(String::from("capture duration must be from 1s to 5m"));
    }
    let seconds = digits
        .parse::<u64>()
        .ok()
        .filter(|amount| *amount > 0)
        .and_then(|amount| amount.checked_mul(multiplier))
        .filter(|seconds| *seconds <= MAX_LIVE_DURATION_SECONDS)
        .ok_or_else(|| String::from("capture duration must be from 1s to 5m"))?;
    Ok(Duration::from_secs(seconds))
}

pub(super) fn source_mapping(value: &str) -> Result<SourceMapping, String> {
    let (capture_source, label) = value
        .split_once('=')
        .ok_or_else(|| String::from("source mapping must use SECTION:INDEX=LABEL"))?;
    let (section, index) = capture_source
        .split_once(':')
        .ok_or_else(|| String::from("source mapping must use SECTION:INDEX=LABEL"))?;
    let label = source_label(label)?;
    Ok(SourceMapping {
        section: section
            .parse()
            .map_err(|_| String::from("source section must be a u32"))?,
        index: index
            .parse()
            .map_err(|_| String::from("source index must be a u32"))?,
        label,
    })
}

pub(super) fn source_label(value: &str) -> Result<String, String> {
    if !super::model::valid_source_label(value) {
        return Err(String::from(
            "source label must use 1 to 64 ASCII letters, digits, '.', '_', ':', '/', or '-'",
        ));
    }
    Ok(value.to_owned())
}

pub(super) const fn limit(
    duration: Option<Duration>,
    packets: Option<u32>,
) -> Result<LiveLimit, &'static str> {
    match (duration, packets) {
        (Some(duration), None) => Ok(LiveLimit::Duration(duration)),
        (None, Some(packets)) => Ok(LiveLimit::Packets(packets)),
        (None, None) => Err("live capture requires --duration or --packets"),
        (Some(_), Some(_)) => Err("--duration and --packets are mutually exclusive"),
    }
}

#[cfg(feature = "workbench")]
pub(super) fn memory_limit(value: &str) -> Result<u64, String> {
    if value != "auto" {
        return parse_byte_size(value);
    }
    #[cfg(target_os = "linux")]
    {
        crate::system_memory::automatic_limit(std::path::Path::new("/proc"))
            .map_err(|error| format!("cannot size recovery memory automatically ({error}). Set --memory-limit SIZE explicitly"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(super::model::RecoveryOptions::default().memory_limit)
    }
}
