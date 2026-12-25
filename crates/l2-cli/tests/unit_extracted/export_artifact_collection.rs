use super::{ArtifactCollection, ArtifactLimits, OmissionReason, read_chunk_or_eof};
use std::io::{self, Read};

struct ShortReadSource<'a> {
    data: &'a [u8],
    offset: usize,
    interrupt_next: bool,
}

impl Read for ShortReadSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.interrupt_next {
            self.interrupt_next = false;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        self.interrupt_next = true;
        let remaining = self.data.get(self.offset..).unwrap_or(&[]);
        if remaining.is_empty() || buf.is_empty() {
            return Ok(0);
        }
        let take = remaining.len().min(buf.len()).min(3);
        if let (Some(dst), Some(src)) = (buf.get_mut(..take), remaining.get(..take)) {
            dst.copy_from_slice(src);
            self.offset += take;
            return Ok(take);
        }
        Ok(0)
    }
}

#[test]
fn read_chunk_or_eof_merges_short_reads_and_eintr() -> io::Result<()> {
    let payload = b"abcdefghij1234567890";
    let mut reader = ShortReadSource {
        data: payload,
        offset: 0,
        interrupt_next: true,
    };
    let mut buffer = [0_u8; 32];
    let count = read_chunk_or_eof(&mut reader, &mut buffer)?;
    assert_eq!(count, payload.len());
    assert_eq!(buffer.get(..count), Some(payload.as_slice()));
    Ok(())
}

#[test]
fn provenance_omission_reason_treats_overflow_as_omitted() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempfile::tempdir()?;
    let collection = ArtifactCollection::new(dir.path(), ArtifactLimits::default())?;
    assert_eq!(
        collection.provenance_omission_reason(usize::MAX),
        Some(OmissionReason::ProvenanceBytes)
    );
    Ok(())
}
