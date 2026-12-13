use super::*;

#[test]
fn ordered_frames_keep_mapping_hash() -> TestResult {
    const COUNT: usize = 1_024;
    const STRIDE: u64 = 0x20;

    let binary = super::super::support::minimal_elf()?;
    let receipt = receipt_for(&binary)?;
    let map_src = b"large ordered runtime map";
    let (mut trace, corrs) = trace_evidence(Some(0x7000_0002), true);
    let event = trace.events.first_mut().ok_or("trace event missing")?;
    event.bytes = vec![0xA5; 4_096];
    let template = event.frames.first().cloned().ok_or("stack frame missing")?;

    let mut mappings = Vec::with_capacity(COUNT);
    for idx in (0..COUNT).rev() {
        let start = 0x7000_0000 + u64::try_from(idx)? * STRIDE;
        mappings.push(RuntimeModuleMapping {
            runtime_start: start,
            runtime_end: start + 0x10,
            file_offset: 0x100,
        });
    }
    event.frames = (0..COUNT)
        .map(|idx| -> TestResult<TraceCodeFrame> {
            let mut frame = template.clone();
            frame.instruction_pointer = Some(0x7000_0000 + u64::try_from(idx)? * STRIDE + 2);
            Ok(frame)
        })
        .collect::<TestResult<Vec<_>>>()?;

    let module_map = RuntimeModuleMap {
        binary_sha256: receipt.source_sha256.clone(),
        mapping_source_sha256: l2_workbench::sha256(map_src),
        process_id: Some(1_234),
        mappings,
    };
    let report = link_default(
        &binary,
        &receipt,
        &module_map,
        &trace,
        &corrs,
        Some(map_src),
        CodeLinkLimits {
            max_mappings: COUNT,
            max_links: COUNT,
        },
    )?;
    assert_eq!((report.links.len(), report.omitted_links), (COUNT, 0));
    let expected_io_hash = l2_workbench::sha256(&trace.events.first().ok_or("event")?.bytes);
    for (idx, link) in report.links.iter().enumerate() {
        assert_eq!(
            (
                link.mapping_index,
                link.io_bytes_sha256.as_str(),
                link.status
            ),
            (
                Some(COUNT - idx - 1),
                expected_io_hash.as_str(),
                CodeLinkStatus::FunctionMatchedWithPacketEvidence
            )
        );
    }
    Ok(())
}

#[test]
fn adjacent_ranges_use_half_open() -> TestResult {
    let binary = super::super::support::minimal_elf()?;
    let receipt = receipt_for(&binary)?;
    let map_src = b"adjacent runtime ranges";
    let base = 0x7000_0000;
    let module_map = RuntimeModuleMap {
        binary_sha256: receipt.source_sha256.clone(),
        mapping_source_sha256: l2_workbench::sha256(map_src),
        process_id: Some(1_234),
        mappings: vec![
            RuntimeModuleMapping {
                runtime_start: base + 0x10,
                runtime_end: base + 0x20,
                file_offset: 0x100,
            },
            RuntimeModuleMapping {
                runtime_start: base,
                runtime_end: base + 0x10,
                file_offset: 0x100,
            },
            RuntimeModuleMapping {
                runtime_start: base + 0x20,
                runtime_end: base + 0x30,
                file_offset: 0x108,
            },
        ],
    };
    let (mut trace, corrs) = trace_evidence(Some(base), true);
    let event = trace.events.first_mut().ok_or("trace event missing")?;
    let template = event.frames.first().cloned().ok_or("stack frame missing")?;
    event.frames = [base + 0x10, base + 0x20, base + 0x30]
        .into_iter()
        .map(|ip| {
            let mut f = template.clone();
            f.instruction_pointer = Some(ip);
            f
        })
        .collect();

    let report = link_default(
        &binary,
        &receipt,
        &module_map,
        &trace,
        &corrs,
        Some(map_src),
        CodeLinkLimits {
            max_mappings: 3,
            max_links: 3,
        },
    )?;
    let observed: Vec<_> = report
        .links
        .iter()
        .map(|l| (l.mapping_index, l.status))
        .collect();
    assert_eq!(
        observed,
        [
            (Some(0), CodeLinkStatus::FunctionMatchedWithPacketEvidence),
            (Some(2), CodeLinkStatus::NoFunctionAtMappedOffset),
            (None, CodeLinkStatus::UnmappedRuntimeAddress),
        ]
    );
    Ok(())
}
