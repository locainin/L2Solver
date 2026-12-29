use super::{artifacts::deflated_archive, support::*};
use std::fs;

const GIF: &[u8] =
    b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0;";
const WAV: &[u8] = b"RIFF\x26\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\x40\x1f\0\0\x40\x1f\0\0\x01\0\x08\0data\x02\0\0\0\x80\x80";

#[test]
fn carves_adjacent_media_without_framing() -> TestResult {
    let stream = [b"prefix".as_slice(), GIF, WAV, b"end"].concat();
    let capture = capture_from_frames(&[
        tcp_frame_on_connection(41_000, 8901, false, 99, 0, 2, b"")?,
        tcp_frame_on_connection(41_000, 8901, false, 100, 0, 25, &stream)?,
    ])?;
    let run = Run::missing_tshark("media.pcap", &capture, &["--profile", "fast"])?;
    let files = run.artifacts()?;
    for (ext, expected) in [("gif", GIF), ("wav", WAV)] {
        let file = files
            .iter()
            .find(|path| path.extension().is_some_and(|e| e == ext))
            .ok_or_else(|| format!("missing {ext}"))?;
        assert_eq!(fs::read(file)?, expected);
    }
    Ok(())
}

#[test]
fn warns_on_misnamed_member() -> TestResult {
    let zip = deflated_archive("photo.pdf", GIF)?;
    let run = Run::missing_tshark(
        "member.pcap",
        &capture_with_http_body(&zip)?,
        &["--profile", "fast"],
    )?;
    let file = run
        .artifacts()?
        .into_iter()
        .find(|path| path.extension().is_some_and(|e| e == "gif"))
        .ok_or("missing GIF")?;
    assert_eq!(fs::read(file)?, GIF);
    let summary = run.summary()?;
    assert!(
        summary.contains("photo.pdf") && summary.contains("extension mismatch"),
        "{summary}"
    );
    Ok(())
}

#[test]
fn preserves_damaged_header_as_binary() -> TestResult {
    let bytes = [b"GX".as_slice(), GIF.get(2..).ok_or("GIF header")?].concat();
    let run = Run::missing_tshark(
        "damaged.pcap",
        &capture_with_http_body(&bytes)?,
        &["--profile", "fast"],
    )?;
    let file = run.single_artifact()?;
    assert_eq!(fs::read(&file)?, bytes);
    assert!(file.extension().is_some_and(|e| e == "bin"));
    assert!(
        run.summary()?
            .contains("possible GIF header differs at byte offset 1")
    );
    Ok(())
}

#[test]
fn bare_jxl_uses_external_boundary_only() -> TestResult {
    let raw = b"\xff\x0a\x13\x00\x10\x00\x38\x00\x80";
    let run = Run::missing_tshark(
        "raw.pcap",
        &capture_with_http_body(raw)?,
        &["--profile", "fast"],
    )?;
    let file = run.single_artifact()?;
    assert!(file.extension().is_some_and(|e| e == "jxl"));
    assert_eq!(fs::read(file)?, raw);
    assert!(run.summary()?.contains("signature only"));
    let stream = [b"prefix".as_slice(), raw, b"end"].concat();
    let capture = capture_from_frames(&[
        tcp_frame_on_connection(41_000, 8901, false, 99, 0, 2, b"")?,
        tcp_frame_on_connection(41_000, 8901, false, 100, 0, 25, &stream)?,
    ])?;
    let run = Run::missing_tshark("unframed.pcap", &capture, &["--profile", "fast"])?;
    assert_eq!(run.artifacts()?, Vec::<std::path::PathBuf>::new());
    Ok(())
}

#[test]
fn detects_disguised_images_without_changing_bytes() -> TestResult {
    let gif = [b"%PDF-1".as_slice(), GIF.get(6..).ok_or("GIF header")?].concat();
    let jpeg = b"%PDF-1JFIF\0\x01\x01\0\0\x01\0\x01\0\0\xff\xc2\0\x0b\x08\0\x01\0\x01\x01\x01\x11\0\xff\xda\0\x08\x01\x01\0\0\0\0a\xff\xd9";
    for (data, hint) in [
        (gif.as_slice(), "possible GIF"),
        (jpeg.as_slice(), "possible JPEG"),
    ] {
        let run = Run::missing_tshark(
            "image.pcap",
            &capture_with_http_body(data)?,
            &["--profile", "fast"],
        )?;
        let file = run.single_artifact()?;
        assert!(file.extension().is_some_and(|e| e == "bin"));
        assert_eq!(fs::read(file)?, data);
        assert!(run.summary()?.contains(hint), "missing {hint}");
    }
    Ok(())
}
