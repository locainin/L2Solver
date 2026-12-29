use super::read_box;

#[cfg(test)]
#[path = "../../../tests/export/media/images.rs"]
mod tests;

// Both color tables encode their entry count as a power of two
fn after_palette(bytes: &[u8], flags: u8) -> Option<&[u8]> {
    let size = if flags & 0x80 == 0 {
        0
    } else {
        6 << (flags & 7)
    };
    bytes.get(size..)
}

fn after_blocks(mut bytes: &[u8]) -> Option<&[u8]> {
    loop {
        let (&size, rest) = bytes.split_first()?;
        if size == 0 {
            return Some(rest);
        }
        bytes = rest.get(usize::from(size)..)?;
    }
}

pub(super) fn gif(bytes: &[u8]) -> Option<usize> {
    if !bytes.starts_with(b"GIF89a") && !bytes.starts_with(b"GIF87a") {
        return None;
    }
    gif_body(bytes)
}

// A separately bounded object may retain the full GIF framing after header damage
pub(super) fn gif_body(bytes: &[u8]) -> Option<usize> {
    let header = bytes.get(6..)?;
    let (&[w, wh, h, hh, flags, _, _], rest) = header.split_first_chunk()?;
    if w | wh == 0 || h | hh == 0 {
        return None;
    }
    let mut remaining = after_palette(rest, flags)?;
    let mut has_image = false;
    loop {
        remaining = match remaining {
            [b';', ..] if has_image => return Some(bytes.len() - remaining.len() + 1),
            // Graphic control has one fixed-size block and a terminator
            [b'!', 0xf9, 4, _, _, _, _, 0, tail @ ..] => tail,
            [b'!', 0xff, 11, ..] | [b'!', 0x01, 12, ..] | [b'!', 0xfe, ..] => {
                after_blocks(remaining.get(2..)?)?
            }
            [b',', descriptor @ ..] => {
                let (&[_, _, _, _, w, wh, h, hh, flags], rest) = descriptor.split_first_chunk()?;
                if w | wh == 0 || h | hh == 0 {
                    return None;
                }
                let [2..=8, blocks @ ..] = after_palette(rest, flags)? else {
                    return None;
                };
                if *blocks.first()? == 0 {
                    return None;
                }
                has_image = true;
                after_blocks(blocks)?
            }
            _ => return None,
        };
    }
}

// Stuffed bytes and restart markers belong to the scan. Leave the next
// segment marker intact for the outer reader, including any fill bytes
fn after_scan(mut bytes: &[u8]) -> Option<&[u8]> {
    let mut has_data = false;
    loop {
        let offset = bytes.iter().position(|&byte| byte == 0xff)?;
        has_data |= offset != 0;
        let marker = bytes.get(offset..)?;
        let (code, rest) = marker_code(marker)?;
        match code {
            0 => has_data = true,
            0xd0..=0xd7 => (),
            _ => return has_data.then_some(marker),
        }
        bytes = rest;
    }
}

fn marker_code(mut bytes: &[u8]) -> Option<(u8, &[u8])> {
    bytes = bytes.strip_prefix(&[0xff])?;
    while let Some(rest) = bytes.strip_prefix(&[0xff]) {
        bytes = rest;
    }
    let (&code, rest) = bytes.split_first()?;
    Some((code, rest))
}

pub(super) fn jpeg(bytes: &[u8]) -> Option<usize> {
    let mut remaining = bytes.strip_prefix(&[0xff, 0xd8])?;
    let mut has_frame = false;
    let mut has_scan = false;
    loop {
        let (code, rest) = marker_code(remaining)?;
        match code {
            0xd9 => return has_scan.then_some(bytes.len() - rest.len()),
            0xc0..=0xcf | 0xda..=0xfe => (),
            _ => return None,
        }
        // Segment lengths include the length field but exclude the marker
        let (size, rest) = rest.split_first_chunk()?;
        let length = usize::from(u16::from_be_bytes(*size)).checked_sub(2)?;
        let (segment, tail) = rest.split_at_checked(length)?;
        remaining = tail;
        match code {
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => {
                let [_, _, _, w, low, count, components @ ..] = segment else {
                    return None;
                };
                if w | low == 0 || *count == 0 || components.len() != 3 * usize::from(*count) {
                    return None;
                }
                has_frame = true;
                has_scan = false;
            }
            0xda => {
                let (&count, fields) = segment.split_first()?;
                if !has_frame
                    || !(1..=4).contains(&count)
                    || fields.len() != 2 * usize::from(count) + 3
                {
                    return None;
                }
                remaining = after_scan(tail)?;
                has_scan = true;
            }
            _ => (),
        }
    }
}

pub(super) fn jxl(bytes: &[u8]) -> Option<usize> {
    let rest = bytes.strip_prefix(b"\0\0\0\x0cJXL \r\n\x87\n")?;
    let (b"ftyp", brands, mut remaining) = read_box(rest)? else {
        return None;
    };
    let compatible = brands.strip_prefix(b"jxl \0\0\0\0")?;
    let (brands, extra) = compatible.as_chunks::<4>();
    if !extra.is_empty() || !brands.contains(b"jxl ") {
        return None;
    }
    let mut next = 0;
    loop {
        let (kind, body, tail) = read_box(remaining)?;
        remaining = tail;
        let (last, data) = match kind {
            b"jxlc" if next == 0 => (true, body),
            b"jxlp" => {
                let (index, data) = body.split_first_chunk()?;
                let index = u32::from_be_bytes(*index);
                // The high bit marks the final fragment
                if index & 0x7fff_ffff != next {
                    return None;
                }
                (index >> 31 != 0, data)
            }
            b"JXL " | b"ftyp" | b"jxlc" => return None,
            _ => continue,
        };
        if data.is_empty()
            || (next == 0 && (!data.starts_with(&[0xff, 0x0a]) || (last && data.len() == 2)))
        {
            return None;
        }
        // No container terminator distinguishes optional metadata from a suffix
        if last {
            return Some(bytes.len() - remaining.len());
        }
        next += 1;
    }
}
