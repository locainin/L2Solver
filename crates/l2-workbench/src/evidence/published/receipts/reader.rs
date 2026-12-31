//! Authenticate the full zlib stream while decoding one bounded window at a time

use super::{HEADER, Receipt, invalid};
use flate2::{Decompress, FlushDecompress, Status};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, Read};

pub(super) const WINDOW: usize = 32 * 1024;

pub(super) struct Reader<'a, R> {
    receipt: &'a Receipt,
    input: R,
    zlib: ZlibState<'a>,
    digest: Sha256,
    verified: bool,
}

enum ZlibState<'a> {
    Owned(Decompress),
    Borrowed(&'a mut Decompress),
}

impl ZlibState<'_> {
    const fn get_mut(&mut self) -> &mut Decompress {
        match self {
            Self::Owned(zlib) => zlib,
            Self::Borrowed(zlib) => zlib,
        }
    }
}

impl Receipt {
    pub(super) fn reader<'a>(&'a self, stored: &'a [u8]) -> io::Result<Reader<'a, &'a [u8]>> {
        Ok(self.stream(stored.get(HEADER..).ok_or_else(invalid)?))
    }

    pub(super) fn reader_with<'a>(
        &'a self,
        stored: &'a [u8],
        zlib: &'a mut Decompress,
    ) -> io::Result<Reader<'a, &'a [u8]>> {
        Ok(self.stream_with(stored.get(HEADER..).ok_or_else(invalid)?, zlib))
    }

    pub(super) fn stream<R: BufRead>(&self, input: R) -> Reader<'_, R> {
        Reader {
            receipt: self,
            input,
            zlib: ZlibState::Owned(Decompress::new(true)),
            digest: Sha256::new(),
            verified: false,
        }
    }

    pub(super) fn stream_with<'a, R: BufRead>(
        &'a self,
        input: R,
        zlib: &'a mut Decompress,
    ) -> Reader<'a, R> {
        zlib.reset(true);
        Reader {
            receipt: self,
            input,
            zlib: ZlibState::Borrowed(zlib),
            digest: Sha256::new(),
            verified: false,
        }
    }
}

impl<R: BufRead> Reader<'_, R> {
    fn verify_end(&mut self) -> io::Result<()> {
        let digest = std::mem::take(&mut self.digest).finalize();
        if !self.input.fill_buf()?.is_empty()
            || self.zlib.get_mut().total_out() != self.receipt.length as u64
            || self.receipt.id.strip_prefix("sha256:")
                != Some(l2_core::hex::encode_hex(&digest).as_str())
        {
            return Err(invalid());
        }
        self.verified = true;
        Ok(())
    }
}

impl<R: BufRead> Read for Reader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.verified {
            return Ok(0);
        }
        loop {
            let zlib = self.zlib.get_mut();
            let start = zlib.total_in();
            let before = zlib.total_out();
            let input = self.input.fill_buf()?;
            let status = zlib
                .decompress(input, output, FlushDecompress::None)
                .map_err(|_| invalid())?;
            let consumed = usize::try_from(zlib.total_in() - start).map_err(io::Error::other)?;
            self.input.consume(consumed);
            let total = zlib.total_out();
            if total > self.receipt.length as u64 {
                return Err(invalid());
            }
            let count = usize::try_from(total - before).map_err(io::Error::other)?;
            self.digest.update(output.get(..count).ok_or_else(invalid)?);
            // A final decoded JSON byte does not imply a valid trailer. Never
            // signal EOF before checking the checksum, length and stored SHA
            if status == Status::StreamEnd {
                self.verify_end()?;
                return Ok(count);
            }
            if count != 0 {
                return Ok(count);
            }
            if consumed == 0 {
                return Err(invalid());
            }
        }
    }
}
