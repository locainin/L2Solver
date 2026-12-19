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
    write!(output, "{}", HexColon(&address))
}

/// Render source bytes with terminal controls escaped
///
/// # Errors
/// Returns the output error when the destination rejects the rendered bytes
pub fn bytes(output: &mut impl Write, value: &[u8]) -> io::Result<()> {
    // ASCII escapes retain the original bytes without interpreting terminal commands
    for byte in value.escape_ascii() {
        output.write_all(&[byte])?;
    }
    Ok(())
}
