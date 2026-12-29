use super::read_box;

#[cfg(test)]
#[path = "../../../tests/export/media/av.rs"]
mod tests;

fn wave_chunk(bytes: &[u8]) -> Option<(&[u8; 4], &[u8], &[u8])> {
    let (kind, rest) = bytes.split_first_chunk()?;
    let (len, rest) = rest.split_first_chunk()?;
    let len = usize::try_from(u32::from_le_bytes(*len)).ok()?;
    let (body, rest) = rest.split_at_checked(len)?;
    // Odd payload lengths have one pad byte outside the declared chunk length
    Some((kind, body, rest.get(len % 2..)?))
}

fn valid_wave_format(body: &[u8]) -> bool {
    // Even extended codecs need the base fields and nonzero format, channels and sample rate
    let Some(base) = body.first_chunk::<16>() else {
        return false;
    };
    let (format, rest) = base.split_at(2);
    let (channels, rest) = rest.split_at(2);
    let (sample_rate, _) = rest.split_at(4);
    format != [0; 2] && channels != [0; 2] && sample_rate != [0; 4]
}

// RIFF sizes exclude the first eight bytes and include padding between chunks
pub(super) fn wav(bytes: &[u8]) -> Option<usize> {
    let (size, rest) = bytes.strip_prefix(b"RIFF")?.split_first_chunk()?;
    let size = usize::try_from(u32::from_le_bytes(*size)).ok()?;
    let mut chunks = rest.get(..size)?.strip_prefix(b"WAVE")?;
    let mut format = false;
    let mut data = false;
    while !chunks.is_empty() {
        let (kind, body, tail) = wave_chunk(chunks)?;
        chunks = tail;
        match kind {
            b"fmt " if !format && valid_wave_format(body) => format = true,
            b"fmt " => return None,
            b"data" if !format => return None,
            b"data" => data |= !body.is_empty(),
            _ => {}
        }
    }
    data.then_some(size + 8)
}

fn after_id3(bytes: &[u8]) -> Option<&[u8]> {
    let (header, rest) = bytes.split_first_chunk::<10>()?;
    let [_, _, _, version, revision, flags, a, b, c, d] = *header;
    if !(2..=4).contains(&version) || revision == 255 || flags & (0xff >> version) != 0 {
        return None;
    }
    // Each size byte carries seven bits, with an optional separate v2.4 footer
    let mut size = 0usize;
    for byte in [a, b, c, d] {
        if byte >= 128 {
            return None;
        }
        size = size * 128 + usize::from(byte);
    }
    let rest = rest.get(size..)?;
    if flags & 0x10 != 0 {
        return rest.strip_prefix(b"3DI")?.strip_prefix(header.get(3..)?);
    }
    Some(rest)
}

fn frame_length(header: [u8; 4]) -> Option<usize> {
    const MPEG1: [usize; 15] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const MPEG2: [usize; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    let [sync, layer, rate, mode] = header;
    if sync != 0xff || layer & 0xe6 != 0xe2 || rate < 16 || mode & 3 == 2 {
        return None;
    }
    // Layer III uses half as many samples per frame in MPEG-2 and 2.5
    let (rates, coefficient, divisor) = match (layer >> 3) & 3 {
        3 => (MPEG1, 144_000, 1),
        2 => (MPEG2, 72_000, 2),
        0 => (MPEG2, 72_000, 4),
        _ => return None,
    };
    let bitrate = rates.get(usize::from(rate >> 4))?;
    let hz = [44_100, 48_000, 32_000].get(usize::from((rate >> 2) & 3))? / divisor;
    Some(coefficient * bitrate / hz + usize::from((rate >> 1) & 1))
}

pub(super) fn mp3(bytes: &[u8]) -> Option<usize> {
    let tagged = bytes.starts_with(b"ID3");
    let mut rest = if tagged { after_id3(bytes)? } else { bytes };
    let mut frames = 0usize;
    let mut stream = None;
    while matches!(rest, [0xff, 0xe0..=0xff, ..]) {
        let header = rest.first_chunk::<4>()?;
        let len = frame_length(*header)?;
        // Bitrate and padding can vary, version and sample rate must agree
        let [_, layer, rate, _] = *header;
        let key = (layer & 0x18, rate & 0x0c);
        if stream.replace(key).is_some_and(|previous| previous != key) {
            return None;
        }
        rest = rest.get(len..)?;
        frames += 1;
    }
    // A single sync word without a tag is weak evidence for a stream
    if frames == 0 || (!tagged && frames == 1) {
        return None;
    }
    if rest.starts_with(b"TAG") {
        rest = rest.get(128..)?;
    }
    Some(bytes.len() - rest.len())
}

pub(super) fn mp4(bytes: &[u8]) -> Option<usize> {
    let (b"ftyp", brands, mut rest) = read_box(bytes)? else {
        return None;
    };
    if brands.len() < 8 || !brands.len().is_multiple_of(4) {
        return None;
    }
    let mut movie = false;
    let mut data = false;
    // Stop at unknown box types, including the next file's ftyp
    while let Some(kind) = rest.get(4..8) {
        match kind {
            b"moov" | b"mdat" | b"free" | b"skip" | b"wide" | b"uuid" | b"moof" | b"mfra"
            | b"styp" | b"sidx" | b"ssix" | b"prft" | b"emsg" | b"meta" | b"pdin" | b"pssh" => {}
            _ => break,
        }
        let (_, body, tail) = read_box(rest)?;
        match kind {
            b"moov" if movie || body.len() < 8 => return None,
            b"moov" => movie = true,
            // Earlier media cannot satisfy a newly opened fragment
            b"moof" if !movie || body.len() < 8 => return None,
            b"moof" => data = false,
            b"mdat" => data |= !body.is_empty(),
            b"uuid" if body.len() < 16 => return None,
            _ => {}
        }
        rest = tail;
    }
    (movie && data).then_some(bytes.len() - rest.len())
}
