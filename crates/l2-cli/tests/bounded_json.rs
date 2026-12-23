#[path = "../src/bounded_json.rs"]
mod bounded_json;

use std::io::Cursor;

#[test]
fn enforces_json_byte_budget() -> Result<(), Box<dyn std::error::Error>> {
    let value: Vec<u8> = bounded_json::read(Cursor::new(b"[1]"), 3)?;
    assert_eq!(value, [1]);
    assert!(bounded_json::read::<Vec<u8>>(Cursor::new(b"[1] "), 3).is_err());
    assert!(bounded_json::read::<Vec<u8>>(Cursor::new(b"[1]x"), 4).is_err());
    Ok(())
}

#[test]
fn rejects_malformed_json_inputs() {
    let nested = format!("{}0{}", "[".repeat(150), "]".repeat(150));
    assert!(bounded_json::read::<serde_json::Value>(Cursor::new(nested), 1024).is_err());
    assert!(bounded_json::read::<Vec<u8>>(Cursor::new(b"[1"), 3).is_err());
    assert!(bounded_json::read::<Vec<u8>>(std::io::repeat(b' '), 8).is_err());
}

#[test]
fn over_budget_reads_only_one_probe_byte() -> Result<(), Box<dyn std::error::Error>> {
    for maximum in [0, 1, 3, 5] {
        let mut input = Cursor::new(b"[1234] trailing");
        assert!(bounded_json::read_bytes(&mut input, maximum).is_err());
        assert_eq!(input.position(), maximum + 1);
    }
    let mut input = Cursor::new(b"[]");
    assert!(bounded_json::read_bytes(&mut input, u64::MAX).is_err());
    assert_eq!(input.position(), 0);
    assert_eq!(bounded_json::read_bytes(&mut input, 2)?, b"[]");
    Ok(())
}

#[test]
fn multibyte_json_budget_is_in_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let input = "\"é\"".as_bytes();
    assert_eq!(bounded_json::read::<String>(input, 4)?, "é");
    assert!(bounded_json::read::<String>(input, 3).is_err());
    Ok(())
}

#[test]
fn file_limit_precedes_parsing_and_preserves_the_tail() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Seek, Write};
    let mut file = tempfile::tempfile()?;
    file.write_all(b"skip[1]xtrue")?;
    file.seek(std::io::SeekFrom::Start(4))?;

    // The probe is invalid JSON, but the size failure must win before parsing
    let error = bounded_json::read::<Vec<u8>>(&mut file, 3)
        .err()
        .ok_or("accepted oversized JSON")?;
    assert_eq!(error.to_string(), "JSON input exceeds its byte limit");
    assert_eq!(file.stream_position()?, 8);
    assert!(bounded_json::read::<bool>(&mut file, 4)?);
    assert_eq!(bounded_json::read_bytes(&mut file, 0)?, b"");
    file.rewind()?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    assert_eq!(contents, b"skip[1]xtrue");
    Ok(())
}

#[test]
fn read_failure_after_valid_json_is_not_eof() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{self, Read};
    struct FailedTail;
    impl Read for FailedTail {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::TimedOut.into())
        }
    }

    // A complete value still needs a successful probe for trailing data
    let input = b"42".as_slice().chain(FailedTail);
    let error = bounded_json::read::<u8>(input, 2)
        .err()
        .ok_or("ignored probe failure")?;
    assert_eq!(
        error.downcast::<io::Error>()?.kind(),
        io::ErrorKind::TimedOut
    );
    Ok(())
}

#[test]
fn file_bytes_are_distinct_from_json_values() -> Result<(), Box<dyn std::error::Error>> {
    let raw = b"[0]\0\xff";
    assert_eq!(bounded_json::read_bytes(raw.as_slice(), 5)?, raw);
    let error = bounded_json::read::<u8>(b"256".as_slice(), 3)
        .err()
        .ok_or("accepted out-of-range value")?;
    assert!(error.downcast::<serde_json::Error>()?.is_data());
    Ok(())
}
