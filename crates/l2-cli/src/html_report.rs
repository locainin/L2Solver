//! Static report pages escape all report text before adding it to HTML

use std::{
    error::Error,
    io::{self, Write},
};

// The CSP hash covers STYLE exactly, so both values change together
const DOCUMENT_PREFIX: &[u8] = b"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-nEs63+zSVYcJ0I0tlXhG/nHIiqkuJ3435paiurz9wxg='; base-uri 'none'; form-action 'none'\"><title>";
const STYLE: &[u8] = b"body{max-width:76rem;margin:3rem auto;padding:0 1.5rem;background:#10171c;color:#e2e9ed;font:16px/1.6 system-ui}h1,a,summary{color:#85d5ce}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:14px/1.6 ui-monospace,monospace;border-top:1px solid #34464e;padding-top:1.5rem}summary{cursor:pointer}nav ul{columns:18rem}li{break-inside:avoid}details{margin:1rem 0}section{scroll-margin-top:1rem}";

pub fn write(output: &mut impl Write, report: &str) -> io::Result<()> {
    begin(output, "L2Solver passive survey")?;
    write_pre(output, report)?;
    end(output)
}

pub fn write_pre(output: &mut impl Write, text: &str) -> io::Result<()> {
    output.write_all(b"<pre>")?;
    escaped(output, text)?;
    output.write_all(b"</pre>")
}

pub fn write_pre_from<E: Into<Box<dyn Error>>>(
    output: &mut impl Write,
    render: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
) -> Result<(), Box<dyn Error>> {
    // Render plain text first so the whole preformatted block can be HTML-escaped once
    let mut buffer = Vec::new();
    render(&mut buffer).map_err(Into::into)?;
    write_pre(output, std::str::from_utf8(&buffer)?)?;
    Ok(())
}

pub fn begin(output: &mut impl Write, title: &str) -> io::Result<()> {
    output.write_all(DOCUMENT_PREFIX)?;
    escaped(output, title)?;
    output.write_all(b"</title><style>")?;
    output.write_all(STYLE)?;
    output.write_all(b"</style></head><body><h1>")?;
    escaped(output, title)?;
    output.write_all(b"</h1>")
}

pub fn escaped(output: &mut impl Write, text: &str) -> io::Result<()> {
    // Write safe slices in bulk between HTML-special ASCII bytes to avoid per-char writes
    let bytes = text.as_bytes();
    let mut safe_start = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        let replacement: &[u8] = match byte {
            b'&' => b"&amp;",
            b'<' => b"&lt;",
            b'>' => b"&gt;",
            b'"' => b"&quot;",
            b'\'' => b"&#39;",
            _ => continue,
        };
        if let Some(prefix) = bytes.get(safe_start..index)
            && !prefix.is_empty()
        {
            output.write_all(prefix)?;
        }
        output.write_all(replacement)?;
        safe_start = index + 1;
    }
    if let Some(tail) = bytes.get(safe_start..)
        && !tail.is_empty()
    {
        output.write_all(tail)?;
    }
    Ok(())
}

pub fn end(output: &mut impl Write) -> io::Result<()> {
    output.write_all(b"</body></html>\n")
}

#[cfg(test)]
mod tests {
    use super::escaped;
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
    fn escaped_bulk_writes_safe_slices_and_escapes_specials() {
        let mut out = CountingWriter {
            bytes: Vec::new(),
            writes: 0,
        };
        assert!(escaped(&mut out, "hello <world> & \"café\" 'ok'").is_ok());
        assert_eq!(
            out.bytes,
            b"hello &lt;world&gt; &amp; &quot;caf\xc3\xa9&quot; &#39;ok&#39;"
        );
        // Safe runs are emitted in bulk rather than one write per character
        assert!(out.writes < 15);
    }
}
