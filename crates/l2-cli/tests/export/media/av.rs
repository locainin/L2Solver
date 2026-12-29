use super::{mp3, mp4, wav};

fn check_boundary(parse: fn(&[u8]) -> Option<usize>, file: &[u8]) {
    for end in 0..file.len() {
        assert_eq!(file.get(..end).and_then(parse), None, "prefix {end}");
    }
    assert_eq!(parse(file), Some(file.len()));
    assert_eq!(parse(&[file, b"unrelated"].concat()), Some(file.len()));
}

#[test]
fn wave_counts_chunk_padding() {
    let file = b"RIFF0\0\0\0WAVEJUNK\x01\0\0\0x\0fmt \x10\0\0\0\x01\0\x01\0@\x1f\0\0@\x1f\0\0\x01\0\x08\0data\x01\0\0\0x\0";
    check_boundary(wav, file);
    assert_eq!(wav(b"RIFF\x04\0\0\0WAVE"), None);
    assert_eq!(wav(b"RIFF\x0c\0\0\0WAVEdata\xff\xff\xff\xff"), None);
}

fn frame(header: [u8; 4], len: usize) -> Vec<u8> {
    let mut data = header.to_vec();
    data.resize(len, 0);
    data
}

#[test]
fn raw_mp3_needs_consecutive_frames() {
    let first = frame([0xff, 0xfb, 0x90, 0], 417);
    let second = frame([0xff, 0xfb, 0xa2, 0], 523);
    let run = [first, second].concat();
    check_boundary(mp3, &run);
    assert_eq!(mp3(&[run.as_slice(), b"\xff\xfb\x90\0"].concat()), None);
}

#[test]
fn tagged_mp3_requires_audio() {
    let tag = b"ID3\x04\0\0\0\0\0\x02\0\0";
    let audio = frame([0xff, 0xf3, 0x80, 0], 208);
    check_boundary(mp3, &[tag.as_slice(), &audio].concat());
    assert_eq!(
        mp3(&[b"ID3\x04\0\0\0\0\0\x80".as_slice(), &audio].concat()),
        None
    );
    assert_eq!(
        mp3(&[tag.as_slice(), &frame([0xff, 0xfb, 0xfc, 0], 417)].concat()),
        None
    );
}

const FTYP: &[u8] = b"\0\0\0\x10ftypisom\0\0\0\0";
const MOOV: &[u8] = b"\0\0\0\x10moov\0\0\0\x08mvhd";
const MDAT: &[u8] = b"\0\0\0\x01mdat\0\0\0\0\0\0\0\x11x";

#[test]
fn mp4_handles_extended_sizes_and_movie_at_end() {
    check_boundary(mp4, &[FTYP, b"\0\0\0\x08free", MDAT, MOOV].concat());
    let file = [FTYP, MOOV, MDAT].concat();
    check_boundary(mp4, &file);
    assert_eq!(mp4(&file.repeat(2)), Some(file.len()));
    assert_eq!(mp4(&[file.as_slice(), b"\0\0\0\x10moof"].concat()), None);
}

#[test]
fn mp4_rejects_indeterminate_or_invalid_sizes() {
    for tail in [
        b"\0\0\0\0mdatx".as_slice(),
        b"\0\0\0\x07mdat",
        b"\0\0\0\x01mdat\xff\xff\xff\xff\xff\xff\xff\xff",
    ] {
        assert_eq!(mp4(&[FTYP, MOOV, tail].concat()), None);
    }
}

#[test]
fn mp3_counts_matching_footer_and_legacy_tag() {
    let header = b"ID3\x04\0\x10\0\0\0\0";
    let footer = b"3DI\x04\0\x10\0\0\0\0";
    let audio = frame([0xff, 0xe3, 0x80, 0], 417);
    let legacy = frame(*b"TAGx", 128);
    let file = [header.as_slice(), footer, &audio, &legacy].concat();
    assert_eq!(mp3(&file), Some(file.len()));
    assert_eq!(mp3(&[header.as_slice(), &audio].concat()), None);
    assert_eq!(
        mp3(&[header.as_slice(), footer, &audio, b"TAG"].concat()),
        None
    );
}

#[test]
fn fragment_needs_following_media_data() {
    let fragment = b"\0\0\0\x10moof\0\0\0\x08mfhd";
    let incomplete = [FTYP, MOOV, fragment, MDAT, fragment].concat();
    assert_eq!(mp4(&incomplete), None);
    let file = [incomplete.as_slice(), MDAT].concat();
    assert_eq!(mp4(&file), Some(file.len()));
}

#[test]
fn wave_requires_one_valid_format_before_nonempty_data() -> Result<(), Box<dyn std::error::Error>> {
    let format = b"fmt \x10\0\0\0\x01\0\x01\0@\x1f\0\0@\x1f\0\0\x01\0\x08\0";
    let samples = b"data\x02\0\0\0xy";
    let check = |chunks: &[&[u8]]| -> Result<_, std::num::TryFromIntError> {
        let mut body = b"WAVE".to_vec();
        for chunk in chunks {
            body.extend_from_slice(chunk);
        }
        let size = u32::try_from(body.len())?.to_le_bytes();
        Ok(wav(&[b"RIFF".as_slice(), &size, &body].concat()))
    };
    assert_eq!(check(&[b"fmt \x02\0\0\0\x01\0", samples])?, None);
    assert_eq!(check(&[samples, format])?, None);
    assert_eq!(check(&[format, format, samples])?, None);
    assert_eq!(check(&[format, b"data\0\0\0\0"])?, None);
    for field in [8..10, 10..12, 12..16] {
        let mut invalid = *format;
        invalid.get_mut(field).ok_or("format field")?.fill(0);
        assert_eq!(check(&[&invalid, samples])?, None);
    }
    Ok(())
}
