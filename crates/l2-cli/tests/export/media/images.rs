use super::{gif, jpeg, jxl};

fn check_boundary(read: fn(&[u8]) -> Option<usize>, image: &[u8]) {
    for length in 0..image.len() {
        assert_eq!(read(image.split_at(length).0), None, "prefix of {length}");
    }
    assert_eq!(read(image), Some(image.len()));
    assert_eq!(
        read(&[image, b"unrelated bytes"].concat()),
        Some(image.len())
    );
    assert_eq!(read(&[b"prefix".as_slice(), image].concat()), None);
}

const GIF_HEADER: &[u8] = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff";
const FRAME: &[u8] = b",\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0";

#[test]
fn gif_skips_tables_and_sub_blocks() {
    let comment = b"!\xfe\x01;\x02;;\0";
    check_boundary(gif, &[GIF_HEADER, comment, FRAME, FRAME, b";"].concat());
    check_boundary(
        gif,
        b"GIF87a\x01\0\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\x80;;;abc\x02\x02D\x01\0;",
    );
}

#[test]
fn gif_requires_image_data() {
    for body in [
        b";".as_slice(),
        b",\0\0\0\0\x01\0\x01\0\0\x02\0;",
        b"!\xfe\xff;",
    ] {
        assert_eq!(gif(&[GIF_HEADER, body].concat()), None);
    }
}

const SOF: &[u8] = b"\xff\xc2\0\x0b\x08\0\x01\0\x01\x01\x01\x11\0";
const SOS: &[u8] = b"\xff\xda\0\x08\x01\x01\0\0\0\0";
const SOI: &[u8] = b"\xff\xd8";
const EOI: &[u8] = b"\xff\xd9";

#[test]
fn jpeg_tracks_scan_boundaries() {
    let comment = b"\xff\xfe\0\x04\xff\xd9";
    let data = b"a\xff\0\xd9\xff\xd0b";
    check_boundary(
        jpeg,
        &[SOI, comment, SOF, SOS, data, SOS, b"c\xff", EOI].concat(),
    );
}

#[test]
fn jpeg_rejects_missing_or_invalid_segments() {
    for body in [
        vec![],
        [SOF, SOS].concat(),
        [SOS, b"a"].concat(),
        [SOF, b"\xff\xfe\0\x01", SOS, b"a"].concat(),
        [SOF, SOS, b"a", SOI].concat(),
    ] {
        assert_eq!(jpeg(&[SOI, &body, EOI].concat()), None);
    }
}

const JXL: &[u8] = b"\0\0\0\x0cJXL \r\n\x87\n\0\0\0\x14ftypjxl \0\0\0\0jxl ";
const FIRST: &[u8] = b"\0\0\0\x0ejxlp\0\0\0\0\xff\x0a";
const LAST: &[u8] = b"\0\0\0\x0ejxlp\x80\0\0\x01ab";

#[test]
fn jxl_follows_box_sizes_and_fragment_order() {
    check_boundary(jxl, &[JXL, b"\0\0\0\x0cjxlc\xff\x0aab"].concat());
    check_boundary(
        jxl,
        &[JXL, FIRST, b"\0\0\0\x01xml \0\0\0\0\0\0\0\x11x", LAST].concat(),
    );
}

#[test]
fn jxl_rejects_ambiguous_or_incomplete_streams() {
    for body in [
        FIRST,
        LAST,
        b"\0\0\0\0jxlc\xff\x0aab",
        b"\0\0\0\x0cjxlcxxxx",
        b"\0\0\0\x01jxlc\xff\xff\xff\xff\xff\xff\xff\xff",
    ] {
        assert_eq!(jxl(&[JXL, body].concat()), None);
    }
    assert_eq!(jxl(&[JXL, FIRST, FIRST, LAST].concat()), None);
}

#[test]
fn gif_rejects_short_graphic_control() {
    assert_eq!(
        gif(&[GIF_HEADER, b"!\xf9\x01x\0", FRAME, b";"].concat()),
        None
    );
}

#[test]
fn jxl_requires_data_after_signature() {
    assert_eq!(jxl(&[JXL, b"\0\0\0\x0ajxlc\xff\x0a"].concat()), None);
}
