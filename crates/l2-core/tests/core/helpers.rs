use l2_core::hex::{
    HexDecodeError, decode_hex, decode_hex_into, encode_hex, hex_digit, hex_digit_upper,
    hex_nibble, is_ascii_hex, is_lowercase_hex, try_encode_hex,
};
use l2_core::wire::{
    read_u16_be, read_u16_le, read_u32_be, read_u32_le, read_u64_be, read_u64_le, read_u128_le,
    write_u16_be, write_u16_le, write_u32_be, write_u32_le,
};
use l2_core::{MacParseError, display_mac, format_mac, format_mac_ascii, parse_mac};

#[test]
fn hex_round_trips_and_reports_exact_errors() {
    let raw = [0x00, 0x09, 0x0a, 0x5f, 0xab, 0xff];
    assert_eq!(encode_hex(&raw), "00090a5fabff");
    assert_eq!(try_encode_hex(&raw), Ok(String::from("00090a5fabff")));
    assert_eq!(decode_hex("00090A5fAbFf"), Ok(raw.to_vec()));
    assert_eq!(decode_hex(""), Ok(Vec::new()));
    assert_eq!(decode_hex("abc"), Err(HexDecodeError::OddLength));
    assert_eq!(
        decode_hex("01zz"),
        Err(HexDecodeError::InvalidDigit { offset: 2 })
    );
    assert_eq!(
        decode_hex("01a!"),
        Err(HexDecodeError::InvalidDigit { offset: 3 })
    );

    let mut out = vec![0x99];
    assert_eq!(decode_hex_into("dead", &mut out), Ok(()));
    assert_eq!(out, vec![0x99, 0xde, 0xad]);
}

#[test]
fn hex_digits_and_validators_match_ascii_ranges() {
    assert_eq!(hex_digit(0x0a), b'a');
    assert_eq!(hex_digit(0xfa), b'a');
    assert_eq!(hex_digit_upper(0x0f), b'F');
    assert_eq!(hex_nibble(b'9'), Some(9));
    assert_eq!(hex_nibble(b'f'), Some(15));
    assert_eq!(hex_nibble(b'A'), Some(10));
    assert_eq!(hex_nibble(b'g'), None);

    assert!(is_lowercase_hex("0123456789abcdef"));
    assert!(!is_lowercase_hex("0123456789ABCDEF"));
    assert!(is_ascii_hex("0123456789abcdefABCDEF"));
    assert!(!is_ascii_hex("0123g"));
}

#[test]
fn wire_readers_and_writers_handle_bounds_and_endianness() {
    let mut buf = [0_u8; 20];
    assert_eq!(write_u16_be(&mut buf, 0, 0x1234), Some(()));
    assert_eq!(write_u32_be(&mut buf, 2, 0x89ab_cdef), Some(()));
    assert_eq!(write_u16_le(&mut buf, 6, 0x5678), Some(()));
    assert_eq!(write_u32_le(&mut buf, 8, 0x0102_0304), Some(()));
    assert_eq!(write_u16_be(&mut buf, 19, 1), None);
    assert_eq!(write_u32_le(&mut buf, 17, 1), None);

    assert_eq!(read_u16_be(&buf, 0), Some(0x1234));
    assert_eq!(read_u32_be(&buf, 2), Some(0x89ab_cdef));
    assert_eq!(read_u16_le(&buf, 6), Some(0x5678));
    assert_eq!(read_u32_le(&buf, 8), Some(0x0102_0304));
    assert_eq!(read_u64_be(&buf, 0), Some(0x1234_89ab_cdef_7856));
    assert_eq!(read_u64_le(&buf, 4), Some(0x0102_0304_5678_efcd));
    assert_eq!(
        read_u128_le(&buf, 0),
        Some(u128::from_le_bytes(
            buf.first_chunk::<16>().copied().unwrap_or([0; 16])
        ))
    );
    assert_eq!(read_u16_be(&buf, 19), None);
    assert_eq!(read_u64_be(&buf, usize::MAX), None);
    assert_eq!(read_u128_le(&buf, 5), None);
}

#[test]
fn mac_formatting_and_parsing_round_trip() {
    let bytes = [0x02, 0xab, 0x00, 0x5e, 0x10, 0xff];
    assert_eq!(&format_mac_ascii(bytes), b"02:ab:00:5e:10:ff");
    assert_eq!(format_mac(bytes), "02:ab:00:5e:10:ff");
    assert_eq!(display_mac(bytes).to_string(), "02:ab:00:5e:10:ff");
    assert_eq!(parse_mac("02:AB:00:5e:10:Ff"), Ok(bytes));

    assert_eq!(
        parse_mac("02:ab:00:5e:10"),
        Err(MacParseError::InvalidOctetCount)
    );
    assert_eq!(
        parse_mac("02:ab:00:5e:10:ff:00"),
        Err(MacParseError::InvalidOctetCount)
    );
    assert_eq!(
        parse_mac("2:ab:00:5e:10:ff"),
        Err(MacParseError::InvalidOctetLength)
    );
    assert_eq!(
        parse_mac("02:zz:00:5e:10:ff"),
        Err(MacParseError::InvalidHexDigit)
    );
}
