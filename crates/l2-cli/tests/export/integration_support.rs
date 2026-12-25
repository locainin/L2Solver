use l2_workbench::reconstruction::Limits;
use serde_json::Value;
use std::{
    error::Error,
    fs,
    io::{Cursor, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use tempfile::TempDir;

pub(super) const BODY: &[u8] = b"object bytes";
pub(super) const FTP_BODY: &[u8] = b"example FTP transfer bytes\r\n";
pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) struct Run {
    _dir: TempDir,
    pub(super) dest: PathBuf,
    pub(super) output: Output,
}

impl Run {
    pub(super) fn export_bytes(name: &str, bytes: &[u8]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let capture = dir.path().join(name);
        let dest = dir.path().join("output");
        fs::write(&capture, bytes)?;
        let output = export(&capture, Some(&dest))?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    #[cfg(unix)]
    pub(super) fn tshark(
        name: &str,
        bytes: &[u8],
        script: &str,
        flags: &[&str],
    ) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let capture = dir.path().join(name);
        let dest = dir.path().join("output");
        let exe = install_tshark(dir.path(), script)?;
        fs::write(&capture, bytes)?;
        let output = export_with_tshark_flags(&capture, &dest, &exe, flags)?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    pub(super) fn missing_tshark(name: &str, bytes: &[u8], flags: &[&str]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let capture = dir.path().join(name);
        let dest = dir.path().join("output");
        let empty = dir.path().join("empty-path");
        fs::create_dir(&empty)?;
        fs::write(&capture, bytes)?;
        let output = export_with_tshark_flags(&capture, &dest, &empty, flags)?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    pub(super) fn stdin(bytes: &[u8], path_dir: &Path, flags: &[&str]) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("output");
        let output = export_stdin(bytes, &dest, path_dir, flags)?;
        Ok(Self {
            _dir: dir,
            dest,
            output,
        })
    }

    pub(super) fn assert_code(&self, expected: i32) {
        assert_eq!(
            self.output.status.code(),
            Some(expected),
            "stdout: {}\nstderr: {}\nsummary: {}\nlimitations: {}",
            String::from_utf8_lossy(&self.output.stdout),
            String::from_utf8_lossy(&self.output.stderr),
            fs::read_to_string(self.dest.join("summary.txt")).unwrap_or_default(),
            fs::read_to_string(self.dest.join("limitations.txt")).unwrap_or_default()
        );
    }

    pub(super) fn manifest(&self) -> TestResult<Value> {
        Ok(serde_json::from_slice(&fs::read(
            self.dest.join("manifest.json"),
        )?)?)
    }

    pub(super) fn summary(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.dest.join("summary.txt"))?)
    }

    pub(super) fn limitations(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.dest.join("limitations.txt"))?)
    }

    pub(super) fn artifacts(&self) -> TestResult<Vec<PathBuf>> {
        artifact_paths(&self.dest)
    }

    pub(super) fn single_artifact(&self) -> TestResult<PathBuf> {
        let paths = self.artifacts()?;
        assert_eq!(paths.len(), 1, "expected 1 artifact, got {paths:?}");
        paths
            .into_iter()
            .next()
            .ok_or_else(|| "missing artifact".into())
    }
}

pub(super) fn assert_manifest_u64s(manifest: &Value, expected: &[(&str, u64)]) -> TestResult {
    for (ptr, val) in expected {
        assert_eq!(manifest_u64(manifest, ptr)?, *val, "mismatch at {ptr}");
    }
    Ok(())
}

pub(super) fn assert_contains_all(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            haystack.contains(needle),
            "missing {needle:?} in:\n{haystack}"
        );
    }
}

pub(super) fn export_stdin(
    capture: &[u8],
    dest: &Path,
    path_dir: &Path,
    flags: &[&str],
) -> TestResult<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["extract", "-", "--output"])
        .arg(dest)
        .args(flags)
        .env("PATH", path_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("stdin unavailable")?
        .write_all(capture)?;
    Ok(child.wait_with_output()?)
}

pub(super) fn export(capture: &Path, destination: Option<&Path>) -> Result<Output, std::io::Error> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command.arg("export").arg(capture);
    if let Some(destination) = destination {
        command.arg("--output").arg(destination);
    }
    run_with_private_xdg_directories(command)
}

pub(super) fn run_with_private_xdg_directories(
    mut command: Command,
) -> Result<Output, std::io::Error> {
    let directories = tempfile::tempdir()?;
    let (cache_home, state_home) = (
        directories.path().join("cache"),
        directories.path().join("state"),
    );
    fs::create_dir(&cache_home)?;
    fs::create_dir(&state_home)?;
    command
        .env("XDG_CACHE_HOME", cache_home)
        .env("XDG_STATE_HOME", state_home)
        .output()
}

pub(super) fn is_report(path: &Path) -> bool {
    path.file_name().is_some_and(|n| {
        matches!(
            n.to_str(),
            Some(
                "summary.txt"
                    | "limitations.txt"
                    | "manifest.json"
                    | "evidence.jsonl"
                    | "evidence.jsonl.gz"
            )
        )
    })
}

pub(super) fn manifest_u64(manifest: &Value, pointer: &str) -> TestResult<u64> {
    manifest
        .pointer(pointer)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("manifest count is missing at {pointer}").into())
}

pub(super) fn artifact_paths(directory: &Path) -> TestResult<Vec<PathBuf>> {
    Ok(fs::read_dir(directory)?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|p| !is_report(p))
        .collect())
}

pub(super) fn export_with_tshark(
    capture: &Path,
    destination: &Path,
    executable_directory: &Path,
) -> Result<Output, std::io::Error> {
    export_with_tshark_flags(capture, destination, executable_directory, &[])
}

pub(super) fn export_with_tshark_flags(
    capture: &Path,
    destination: &Path,
    executable_directory: &Path,
    flags: &[&str],
) -> Result<Output, std::io::Error> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .arg("export")
        .arg(capture)
        .arg("--output")
        .arg(destination)
        .args(flags)
        .env("PATH", executable_directory);
    run_with_private_xdg_directories(command)
}

#[cfg(unix)]
pub(super) fn find_program(name: &str) -> TestResult<PathBuf> {
    let search_path = std::env::var_os("PATH").ok_or("PATH is unavailable")?;
    for dir in std::env::split_paths(&search_path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate.canonicalize()?);
        }
    }
    Err(format!("required test program is unavailable: {name}").into())
}

#[cfg(unix)]
pub(super) fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

#[cfg(unix)]
pub(super) fn install_tshark(directory: &Path, export: &str) -> TestResult<PathBuf> {
    install_tshark_for_protocol(directory, &["http", "ftp-data"], "http", export)
}

#[cfg(unix)]
pub(super) fn install_tshark_for_protocol(
    directory: &Path,
    protocols: &[&str],
    export_protocol: &str,
    export: &str,
) -> TestResult<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    if protocols.is_empty()
        || !protocols.contains(&export_protocol)
        || protocols
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return Err("fake TShark protocol types must be safe listed names".into());
    }
    let type_list = protocols
        .iter()
        .map(|p| format!("'     {p}'"))
        .collect::<Vec<_>>()
        .join(" ");
    let exe_dir = directory.join("fake-bin");
    fs::create_dir(&exe_dir)?;
    let exe = exe_dir.join("tshark");
    let script = r#"#!/bin/sh
set -eu
if [ "$1" = -n ] && [ "$2" = -v ]; then printf '%s\n' 'TShark (Wireshark) 4.6.10'; exit 0; fi
if [ "$1" = -G ] && [ "$2" = currentprefs ]; then while IFS= read -r line; do printf '%s\n' "$line"; done < "$WIRESHARK_CONFIG_DIR/profiles/$5/preferences"; exit 0; fi
for argument in "$@"; do if [ "$argument" = help ]; then printf '%s\n' 'The available export object types for the "--export-objects" option are:' __TYPE_LIST__; exit 0; fi; done
capture_file=; destination=; read_capture=0
for argument in "$@"; do
  if [ "$read_capture" -eq 1 ]; then capture_file=$argument; read_capture=0; continue; fi
  case "$argument" in -r) read_capture=1 ;; esac
done
case "$capture_file" in /work/capture.bin) ;; *) exit 67 ;; esac
[ -f "$capture_file" ] && [ ! -L "$capture_file" ] || exit 68
for argument in "$@"; do
  case "$argument" in __EXPORT_PROTOCOL__,*) destination="${argument#__EXPORT_PROTOCOL__,}"; [ -d "$destination" ] || exit 69; __EXPORT__ ;; esac
done
exit 0
"#
    .replace("__TYPE_LIST__", &type_list)
    .replace("__EXPORT_PROTOCOL__", export_protocol)
    .replace("__EXPORT__", export);
    fs::write(&exe, script)?;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o700))?;
    Ok(exe_dir)
}

pub(super) use crate::{
    archive_support::stored_zip as stored_archive,
    packet_support::{pcap_from_frames as capture_from_frames, tcp_frame_on_connection},
    pcap_support::{append_pcap_record, empty_pcap as empty_capture},
    png_support::{tiny_png, tiny_png_rgb as tiny_png_with_rgb},
};

pub(super) fn capture_with_http_body(body: &[u8]) -> TestResult<Vec<u8>> {
    capture_with_declared_http_body(body, body.len())
}

pub(super) fn capture_with_partial_http_body(body: &[u8]) -> TestResult<Vec<u8>> {
    capture_with_declared_http_body(body, body.len().checked_add(1).ok_or("overflow")?)
}

pub(super) fn capture_with_declared_http_body(
    body: &[u8],
    declared_length: usize,
) -> TestResult<Vec<u8>> {
    let mut payload = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {declared_length}\r\n\r\n"
    )
    .into_bytes();
    payload.extend_from_slice(body);
    capture_from_frames(&[tcp_frame(100, 0x02, b"")?, tcp_frame(101, 0x18, &payload)?])
}

pub(super) fn capture_with_ftp_candidate(body: &[u8]) -> TestResult<Vec<u8>> {
    let (epsv, retr, prelim, done) = (
        b"229 Entering Extended Passive Mode (|||10000|)\r\n",
        b"RETR example.txt\r\n",
        b"150 Opening data connection\r\n",
        b"226 Transfer complete\r\n",
    );
    let after_epsv = 501_u32
        .checked_add(u32::try_from(epsv.len())?)
        .ok_or("ovf")?;
    let after_retr = 107_u32
        .checked_add(u32::try_from(retr.len())?)
        .ok_or("ovf")?;
    let after_prelim = after_epsv
        .checked_add(u32::try_from(prelim.len())?)
        .ok_or("ovf")?;
    let after_data = 801_u32
        .checked_add(u32::try_from(body.len())?)
        .ok_or("ovf")?;
    capture_from_frames(&[
        tcp_frame_on_connection(40_000, 21, false, 100, 0, 0x02, b"")?,
        tcp_frame_on_connection(40_000, 21, true, 500, 101, 0x12, b"")?,
        tcp_frame_on_connection(40_000, 21, false, 101, 501, 0x18, b"EPSV\r\n")?,
        tcp_frame_on_connection(40_000, 21, true, 501, 107, 0x18, epsv)?,
        tcp_frame_on_connection(40_001, 10_000, false, 400, 0, 0x02, b"")?,
        tcp_frame_on_connection(40_001, 10_000, true, 800, 401, 0x12, b"")?,
        tcp_frame_on_connection(40_001, 10_000, false, 401, 801, 0x10, b"")?,
        tcp_frame_on_connection(40_000, 21, false, 107, after_epsv, 0x18, retr)?,
        tcp_frame_on_connection(40_000, 21, true, after_epsv, after_retr, 0x18, prelim)?,
        tcp_frame_on_connection(40_001, 10_000, true, 801, 401, 0x18, body)?,
        tcp_frame_on_connection(40_001, 10_000, false, 401, after_data, 0x10, b"")?,
        tcp_frame_on_connection(40_001, 10_000, true, after_data, 401, 0x11, b"")?,
        tcp_frame_on_connection(40_000, 21, true, after_prelim, after_retr, 0x18, done)?,
    ])
}

pub(super) fn capture_with_late_http(
    body: &[u8],
    filler_count: usize,
    filler_length: usize,
) -> TestResult<Vec<u8>> {
    let mut capture = empty_capture();
    let mut filler = vec![0; filler_length];
    filler
        .get_mut(12..14)
        .ok_or("filler")?
        .copy_from_slice(&0x88b5_u16.to_be_bytes());
    let mut num = 0_u32;
    for _ in 0..filler_count {
        append_record(&mut capture, num, &filler)?;
        num = num.checked_add(1).ok_or("ovf")?;
    }
    append_frames(
        &mut capture,
        &mut num,
        &http_flow_frames(40_000, 443, body)?,
    )?;
    Ok(capture)
}

pub(super) fn capture_with_late_same_flow_http(body: &[u8]) -> TestResult<(Vec<u8>, u64, u64)> {
    let limits = Limits::default();
    let mut capture = empty_capture();
    let (mut ts, mut count, mut seq) = (0_u32, 0_u64, 100_u32);
    let syn = tcp_frame_on_connection(40_000, 443, false, seq, 0, 0x02, b"")?;
    let mut prefix_bytes = u64::try_from(syn.len())?;
    append_record(&mut capture, ts, &syn)?;
    (ts, count, seq) = (ts + 1, count + 1, seq + 1);

    let payload = vec![b'x'; 60_000];
    let full_len = tcp_frame_on_connection(40_000, 443, false, seq, 0, 0x18, &payload)?.len();
    let remaining = limits.bytes.checked_sub(syn.len()).ok_or("rem")?;
    for _ in 0..(remaining / full_len) {
        let frame = tcp_frame_on_connection(40_000, 443, false, seq, 0, 0x18, &payload)?;
        append_record(&mut capture, ts, &frame)?;
        (ts, count, seq, prefix_bytes) = (
            ts + 1,
            count + 1,
            seq + u32::try_from(payload.len())?,
            prefix_bytes + u64::try_from(frame.len())?,
        );
    }
    let partial_payload_bytes = (remaining % full_len)
        .checked_sub(full_len - payload.len())
        .ok_or("partial")?;
    if partial_payload_bytes != 0 {
        let partial = vec![b'x'; partial_payload_bytes];
        let frame = tcp_frame_on_connection(40_000, 443, false, seq, 0, 0x18, &partial)?;
        append_record(&mut capture, ts, &frame)?;
        (ts, count, seq, prefix_bytes) = (
            ts + 1,
            count + 1,
            seq + u32::try_from(partial.len())?,
            prefix_bytes + u64::try_from(frame.len())?,
        );
    }
    if prefix_bytes != u64::try_from(limits.bytes)? {
        return Err("prefix did not fill budget".into());
    }

    let header = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut req = header.as_bytes().to_vec();
    req.extend_from_slice(body);
    let req_frame = tcp_frame_on_connection(40_000, 443, false, seq, 0, 0x18, &req)?;
    let hdr_len = req_frame.len().checked_sub(req.len()).ok_or("hdr")?;
    let body_offset =
        u64::try_from(capture.len())? + 16 + u64::try_from(hdr_len)? + u64::try_from(header.len())?;
    append_record(&mut capture, ts, &req_frame)?;
    Ok((capture, count + 1, body_offset))
}

pub(super) fn capture_with_http_flows(flows: &[(u16, &[u8])]) -> TestResult<Vec<u8>> {
    let mut capture = empty_capture();
    let mut num = 0_u32;
    for (port, body) in flows {
        append_frames(&mut capture, &mut num, &http_flow_frames(*port, 443, body)?)?;
    }
    Ok(capture)
}

pub(super) fn capture_with_http_and_peer(body: &[u8]) -> TestResult<Vec<u8>> {
    let mut capture = empty_capture();
    let mut num = 0_u32;
    append_frames(
        &mut capture,
        &mut num,
        &http_flow_frames(40_000, 443, body)?,
    )?;
    append_frames(
        &mut capture,
        &mut num,
        &[
            tcp_frame_on_connection(40_001, 9_001, false, 100, 0, 0x02, b"")?,
            tcp_frame_on_connection(40_001, 9_001, false, 101, 0, 0x18, b"peer traffic")?,
        ],
    )?;
    Ok(capture)
}

pub(super) fn capture_with_independent_http_and_long_flow(
    body: &[u8],
    long_chunks: usize,
    chunk_len: usize,
) -> TestResult<Vec<u8>> {
    let mut capture = empty_capture();
    let mut num = 0_u32;
    append_frames(
        &mut capture,
        &mut num,
        &http_flow_frames(40_000, 443, body)?,
    )?;
    let mut seq = 100_u32;
    append_record(
        &mut capture,
        num,
        &tcp_frame_on_connection(40_001, 9_001, false, seq, 0, 0x02, b"")?,
    )?;
    (num, seq) = (num + 1, seq + 1);
    let payload = vec![b'x'; chunk_len];
    let step = u32::try_from(chunk_len)?;
    for _ in 0..long_chunks {
        append_record(
            &mut capture,
            num,
            &tcp_frame_on_connection(40_001, 9_001, false, seq, 0, 0x18, &payload)?,
        )?;
        (num, seq) = (num + 1, seq + step);
    }
    Ok(capture)
}

pub(super) fn http_flow_frames(
    client_port: u16,
    server_port: u16,
    body: &[u8],
) -> TestResult<Vec<Vec<u8>>> {
    let mut request = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    Ok(vec![
        tcp_frame_on_connection(client_port, server_port, false, 100, 0, 0x02, b"")?,
        tcp_frame_on_connection(client_port, server_port, false, 101, 0, 0x18, &request)?,
    ])
}

pub(super) fn append_frames(
    capture: &mut Vec<u8>,
    next_record: &mut u32,
    frames: &[Vec<u8>],
) -> TestResult {
    for frame in frames {
        append_record(capture, *next_record, frame)?;
        *next_record = next_record.checked_add(1).ok_or("ovf")?;
    }
    Ok(())
}

pub(super) fn append_record(capture: &mut Vec<u8>, number: u32, frame: &[u8]) -> TestResult {
    append_pcap_record(capture, 1, number, frame)
}

pub(super) fn ipv4_fragment_frame() -> TestResult<Vec<u8>> {
    let payload = b"fragment";
    let total = 20_u16 + u16::try_from(payload.len())?;
    let mut frame = vec![0; 14 + 20];
    frame
        .get_mut(12..14)
        .ok_or("eth")?
        .copy_from_slice(&0x0800_u16.to_be_bytes());
    frame.get_mut(14..15).ok_or("ver")?.copy_from_slice(&[0x45]);
    frame.get_mut(16..24).ok_or("ip")?.copy_from_slice(&[
        total.to_be_bytes()[0],
        total.to_be_bytes()[1],
        0,
        42,
        0x20,
        0x01,
        64,
        17,
    ]);
    frame
        .get_mut(26..34)
        .ok_or("addr")?
        .copy_from_slice(&[192, 0, 2, 30, 198, 51, 100, 40]);
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub(super) fn capture_with_supplementary_range_omission() -> TestResult<Vec<u8>> {
    let limits = Limits::default();
    let page_obs = l2_workbench::tcp_range::MAX_OBSERVATIONS + 1;
    let mut frames = Vec::with_capacity(limits.units * 2 + 2);
    frames.push(tcp_frame(100, 0x02, b"")?);
    for _ in 1..limits.units {
        frames.push(tcp_frame(101, 0x10, b"")?);
    }
    for offset in 0..page_obs {
        frames.push(tcp_frame(10_000 + u32::try_from(offset)?, 0x18, b"x")?);
    }
    let after = 10_000 + u32::try_from(page_obs)?;
    for _ in page_obs..(limits.units + 2) {
        frames.push(tcp_frame(after, 0x10, b"")?);
    }
    capture_from_frames(&frames)
}

pub(super) fn tcp_frame(sequence: u32, flags: u8, payload: &[u8]) -> TestResult<Vec<u8>> {
    tcp_frame_on_connection(40_000, 443, false, sequence, 0, flags, payload)
}

pub(super) fn capture_with_packet_block_drops(
    classic_capture: &[u8],
    drops_count: u16,
) -> TestResult<Vec<u8>> {
    let mut reader = l2_pcap::CaptureReader::new(Cursor::new(classic_capture))?;
    let first = reader.next_packet()?.ok_or("no packets")?;
    let ts = first.metadata().timestamp().ok_or("no timestamp")?;
    let cfg = l2_pcap::InterfaceConfig::new_with_link_type(
        first.metadata().link_type(),
        65_535,
        ts.resolution(),
        ts.offset_seconds(),
        first.metadata().fcs(),
    )?;
    let mut writer = l2_pcap::PcapNgWriter::new(Vec::new(), 1_048_576)?;
    writer.add_interface(first.metadata().interface(), cfg)?;
    writer.write_frame(&first)?;
    while let Some(frame) = reader.next_packet()? {
        writer.write_frame(&frame)?;
    }
    writer.finish()?;
    let mut bytes = writer.into_inner();
    let (mut cursor, mut blocks) = (0_usize, 0_u32);
    while cursor < bytes.len() {
        let hdr = bytes.get(cursor..cursor + 8).ok_or("hdr")?;
        let btype = u32::from_le_bytes(hdr.get(..4).ok_or("bt")?.try_into()?);
        let blen = usize::try_from(u32::from_le_bytes(hdr.get(4..8).ok_or("bl")?.try_into()?))?;
        let end = cursor.checked_add(blen).ok_or("ovf")?;
        if blen < 12 || end > bytes.len() {
            return Err("invalid block length".into());
        }
        if btype == 6 {
            bytes
                .get_mut(cursor..cursor + 4)
                .ok_or("bt")?
                .copy_from_slice(&2_u32.to_le_bytes());
            if blocks == 1 {
                bytes
                    .get_mut(cursor + 10..cursor + 12)
                    .ok_or("drops")?
                    .copy_from_slice(&drops_count.to_le_bytes());
            }
            blocks += 1;
        }
        cursor = end;
    }
    if blocks < 2 {
        return Err("need two enhanced packet blocks".into());
    }
    Ok(bytes)
}
