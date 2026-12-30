//! The fixture records byte spans as each packet is appended, before analysis

use super::{Path, TestResult, Value, artifact, digest, files, json};
use crate::{
    export::support::{
        BODY, append_record, capture_with_http_body, stored_archive, tcp_frame_on_connection,
        tiny_png_with_rgb,
    },
    packet_support::add_ipv4_tcp_checksums,
};

const MEMBER: &str = "image.png";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Variant {
    Clean,
    Repeated,
    Conflict,
    Missing,
}

pub(super) struct Transfer {
    pub(super) capture: Vec<u8>,
    pub(super) stream_len: usize,
    pub(super) middle_len: usize,
    archive: Vec<u8>,
    image: Vec<u8>,
    spans: Vec<(u32, usize, usize)>,
}

impl Transfer {
    pub(super) fn new(variant: Variant) -> TestResult<Self> {
        let image = tiny_png_with_rgb([37, 158, 230])?;
        let archive = stored_archive(&[(MEMBER, &image)])?;
        let header = format!(
            "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
            archive.len()
        );
        // Split both the ZIP signature and the enclosed PNG signature across packets
        let start = archive
            .windows(image.len())
            .position(|w| w == image)
            .ok_or("stored PNG")?;
        let second = start + 4;
        let mut transfer = Self {
            // Keep an unrelated flow recoverable even when the archive has a hole
            capture: capture_with_http_body(BODY)?,
            stream_len: header.len() + archive.len(),
            middle_len: second - 2,
            archive,
            image,
            spans: Vec::new(),
        };
        let mut wire = header.as_bytes().to_vec();
        wire.extend_from_slice(&transfer.archive);
        let (head, rest) = wire.split_at_checked(header.len() + 2).ok_or("short ZIP")?;
        let (middle, tail) = rest
            .split_at_checked(transfer.middle_len)
            .ok_or("short member")?;
        let mut number = 2;
        let mut append = |sequence, flags, payload: &[u8], body_len| -> TestResult {
            let mut packet =
                tcp_frame_on_connection(41_000, 80, false, sequence, 0, flags, payload)?;
            add_ipv4_tcp_checksums(&mut packet)?;
            append_record(&mut transfer.capture, number, &packet)?;
            number += 1;
            if body_len > 0 {
                transfer
                    .spans
                    .push((number, transfer.capture.len() - body_len, body_len));
            }
            Ok(())
        };
        append(100, 0x02, &[], 0)?;
        append(101, 0x18, head, 2)?;
        let sequence = 101 + u32::try_from(head.len())?;
        if variant != Variant::Missing {
            append(sequence, 0x18, middle, middle.len())?;
        }
        if matches!(variant, Variant::Repeated | Variant::Conflict) {
            let mut copy = middle.to_vec();
            if variant == Variant::Conflict {
                *copy.last_mut().ok_or("empty retransmission")? ^= 1;
            }
            append(sequence, 0x18, &copy, copy.len())?;
        }
        append(
            sequence + u32::try_from(middle.len())?,
            0x19,
            tail,
            tail.len(),
        )?;
        Ok(transfer)
    }

    pub(super) fn check_intact(&self, output: &Path, manifest: &Value) -> TestResult {
        assert_eq!(manifest.get("export_status"), Some(&json!("complete")));
        artifact(output, manifest, BODY)?;
        let zip = artifact(output, manifest, &self.archive)?;
        let member = artifact(output, manifest, &self.image)?;
        let body = origins(zip)?
            .iter()
            .find(|p| p.get("category").and_then(Value::as_str) == Some("native_http_body"))
            .ok_or("missing HTTP body")?;
        let source = format!("sha256:{}", digest(&self.capture));
        let ranges = self
            .spans
            .iter()
            .map(|&(packet, offset, length)| {
                json!({
                    "source": source,
                    "packet": packet,
                    "offset": offset,
                    "length": length
                })
            })
            .collect();
        assert_eq!(body.pointer("/node/ranges"), Some(&Value::Array(ranges)));
        let id = body
            .get("selected_node_id")
            .and_then(Value::as_u64)
            .ok_or("HTTP body id")?;
        let case = body
            .get("case_id")
            .and_then(Value::as_str)
            .ok_or("HTTP case id")?;
        assert!(
            origins(member)?.iter().any(|origin| {
                origin.get("case_id").and_then(Value::as_str) == Some(case)
                    && origin
                        .pointer("/selection/archive_path")
                        .and_then(Value::as_str)
                        == Some(MEMBER)
                    && origin
                        .pointer("/selection/archive_parent/node_id")
                        .and_then(Value::as_u64)
                        == Some(id)
                    && origin
                        .pointer("/selection/validated_as")
                        .and_then(Value::as_str)
                        == Some("zip_member")
            }),
            "missing validated ZIP member origin"
        );
        Ok(())
    }

    pub(super) fn check_damaged(&self, output: &Path, manifest: &Value) -> TestResult {
        artifact(output, manifest, BODY)?;
        let forbidden = [digest(&self.archive), digest(&self.image)];
        for item in files(manifest)? {
            let hash = item.get("sha256").and_then(Value::as_str).ok_or("hash")?;
            assert!(
                !forbidden.iter().any(|expected| expected == hash),
                "unexpected intact object spanning missing or disputed bytes"
            );
            // A repaired or padded copy would have a new hash but still lack a valid source
            for origin in origins(item)? {
                assert!(
                    !matches!(
                        origin
                            .pointer("/selection/validated_as")
                            .and_then(Value::as_str),
                        Some("zip_structure" | "zip_member" | "png_structure")
                    ),
                    "validated an object spanning missing or disputed bytes"
                );
            }
        }
        Ok(())
    }
}

fn origins(artifact: &Value) -> TestResult<&[Value]> {
    Ok(artifact
        .get("provenance")
        .and_then(Value::as_array)
        .ok_or("missing origin")?)
}
