use super::{Result, members};
use serde_json::json;

fn put(header: &mut [u8; 512], offset: usize, field: &[u8]) -> Result<()> {
    header
        .get_mut(offset..offset + field.len())
        .ok_or("field outside test header")?
        .copy_from_slice(field);
    Ok(())
}

pub fn entry(prefix: &str, name: &str, kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut header = [0_u8; 512];
    put(&mut header, 0, name.as_bytes())?;
    put(&mut header, 100, b"0000644\0")?;
    for offset in [108, 116] {
        put(&mut header, offset, b"0000000\0")?;
    }
    put(&mut header, 124, format!("{:011o}", body.len()).as_bytes())?;
    put(&mut header, 136, b"00000000000\0")?;
    put(&mut header, 148, b"        ")?;
    put(&mut header, 156, &[kind])?;
    put(&mut header, 257, b"ustar\x0000")?;
    put(&mut header, 345, prefix.as_bytes())?;
    let sum: u32 = header.iter().copied().map(u32::from).sum();
    put(&mut header, 148, format!("{sum:06o}\0 ").as_bytes())?;
    let mut encoded = header.to_vec();
    encoded.extend_from_slice(body);
    encoded.resize(encoded.len().next_multiple_of(512), 0);
    Ok(encoded)
}

#[test]
fn names_offsets_and_duplicate_versions() -> Result<()> {
    let archive = [
        entry("", "pool/", b'5', b"")?,
        entry("pool", "v1", b'0', b"first")?,
        entry("", "pool/v1", 0, b"")?,
        vec![0; 1536],
    ]
    .concat();
    let mut files = Vec::new();
    members(&archive, |body, metadata| {
        files.push((body.to_vec(), metadata));
        Ok(())
    })?;
    assert_eq!(
        files,
        vec![
            (
                b"first".to_vec(),
                json!({"member_index":1,"header_offset":512,"data_offset":1024,"length":5,"name":"pool/v1"})
            ),
            (
                vec![],
                json!({"member_index":2,"header_offset":1536,"data_offset":2048,"length":0,"name":"pool/v1"})
            ),
        ]
    );
    Ok(())
}

#[test]
fn damaged_or_unsupported_tail_emits_nothing() -> Result<()> {
    let first = entry("", "valid", b'0', b"ok")?;
    let mut checksum = entry("", "next", b'0', b"value")?;
    *checksum.first_mut().ok_or("checksum fixture")? ^= 1;
    let mut padding = entry("", "next", b'0', b"value")?;
    *padding.last_mut().ok_or("padding fixture")? = 1;
    let mut size = entry("", "next", b'0', b"value")?;
    *size.get_mut(124).ok_or("size fixture")? = b'8';
    for bad in [
        checksum,
        padding,
        size,
        entry("", "link", b'2', b"")?,
        entry("", "extended", b'x', b"x")?,
        entry("..", "escape", b'0', b"x")?,
        entry("", "/absolute", b'0', b"x")?,
        entry("", "folder\\escape", b'0', b"x")?,
        entry("", "folder/", b'5', b"unexpected")?,
    ] {
        reject(&[first.as_slice(), &bad, &[0; 1024]].concat());
    }
    // Missing second end block, partial block, truncated body or appended data
    for tail in [
        vec![0; 512],
        vec![0; 1023],
        [vec![0; 1024], vec![1; 512]].concat(),
    ] {
        reject(&[first.as_slice(), &tail].concat());
    }
    reject(first.get(..512).ok_or("header")?);
    Ok(())
}

fn reject(data: &[u8]) {
    let mut emitted = false;
    let result = members(data, |_, _| {
        emitted = true;
        Ok(())
    });
    assert!(result.is_err_and(|e| e.is::<super::InvalidTar>()));
    assert!(!emitted);
}

#[test]
fn writer_failure_stops_the_walk() -> Result<()> {
    let archive = [
        entry("", "first", b'0', b"1")?,
        entry("", "second", b'0', b"2")?,
        vec![0; 1024],
    ]
    .concat();
    let mut attempts = 0;
    let error = members(&archive, |_, _| {
        attempts += 1;
        Err(std::io::Error::other("writer failed").into())
    });
    assert!(error.is_err_and(|e| e.is::<std::io::Error>()));
    assert_eq!(attempts, 1);
    Ok(())
}
