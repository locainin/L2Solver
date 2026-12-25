use l2_workbench::evidence::Case;
use std::{
    error::Error,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

pub use crate::{
    archive_support::stored_zip_bytes as stored_zip_entries, packet_support::ipv4_header_frame,
    pcap_support::empty_pcap as empty_capture,
};

pub fn run(args: &[&str], input: &[u8]) -> Result<Output, Box<dyn Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(["workbench"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut pipe) = child.stdin.take()
        && let Err(error) = pipe.write_all(input)
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(error.into());
    }
    Ok(child.wait_with_output()?)
}

pub fn ipv4_capture(records: u32) -> Vec<u8> {
    let frame = ipv4_header_frame([192, 0, 2, 1], [192, 0, 2, 2]);
    let mut bytes = empty_capture();
    for record in 0..records {
        bytes.extend_from_slice(&record.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&34_u32.to_le_bytes());
        bytes.extend_from_slice(&34_u32.to_le_bytes());
        bytes.extend_from_slice(&frame);
    }
    bytes
}

pub fn capture_with_truncated_record() -> Vec<u8> {
    let mut bytes = empty_capture();
    for value in [0_u32, 0, 14, 14] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.push(0);
    bytes
}

pub fn save_case(directory: &Path, name: &str, case: &Case) -> Result<PathBuf, Box<dyn Error>> {
    let path = directory.join(name);
    fs::write(&path, case.to_json()?)?;
    Ok(path)
}

pub fn path_arg(path: &Path) -> Result<&str, io::Error> {
    path.to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "test path is not UTF-8"))
}

pub fn stored_zip(name: &[u8], content: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    stored_zip_entries(&[(name, content)])
}
