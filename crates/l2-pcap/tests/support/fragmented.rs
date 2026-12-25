use std::io::{self, Read};

pub struct Fragmented<R> {
    pub inner: R,
    pub limit: usize,
}

impl<R: Read> Read for Fragmented<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = buffer.len().min(self.limit);
        let (destination, _) = buffer.split_at_mut(length);
        self.inner.read(destination)
    }
}
