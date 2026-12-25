//! Terminal rendering never writes network-provided control bytes directly

use std::{
    fmt,
    io::{self, Write},
};

/// Format colon-separated lowercase hexadecimal octets
pub struct HexColon<'a>(pub &'a [u8]);

impl fmt::Display for HexColon<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        for byte in self.0 {
            write!(formatter, "{separator}{byte:02x}")?;
            separator = ":";
        }
        Ok(())
    }
}

/// Render one MAC address into the output stream
///
/// # Errors
/// Returns the output error when the destination rejects the rendered address
pub fn mac(output: &mut impl Write, address: [u8; 6]) -> io::Result<()> {
    output.write_all(&l2_core::format_mac_ascii(address))
}

/// Render source bytes with terminal controls escaped
///
/// # Errors
/// Returns the output error when the destination rejects the rendered bytes
pub fn bytes(output: &mut impl Write, value: &[u8]) -> io::Result<()> {
    // Batch escaped ASCII bytes on the stack to avoid one write call per byte
    let mut chunk = [0_u8; 256];
    let mut len = 0;
    for byte in value.escape_ascii() {
        if let Some(slot) = chunk.get_mut(len) {
            *slot = byte;
            len += 1;
        }
        if len == chunk.len() {
            output.write_all(&chunk)?;
            len = 0;
        }
    }
    if let Some(tail) = chunk.get(..len)
        && !tail.is_empty()
    {
        output.write_all(tail)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::bytes;
    use std::io::{self, Write};

    struct CountingWriter {
        bytes: Vec<u8>,
        writes: usize,
    }

    impl Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn bytes_batches_escaped_output_without_per_byte_writes() {
        let mut out = CountingWriter {
            bytes: Vec::new(),
            writes: 0,
        };
        let input = b"safe-payload\x1b[31m\x00\xff";
        assert!(bytes(&mut out, input).is_ok());
        let expected: Vec<u8> = input.escape_ascii().collect();
        assert_eq!(out.bytes, expected);
        assert_eq!(out.writes, 1);
    }
}
