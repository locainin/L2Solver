use l2_workbench::{
    artifact::{
        self, AnalysisReceipt, CodeLinkError, CodeLinkLimits, CodeLinkReport, CodeLinkSourceChecks,
        CodeLinkStatus, RuntimeModuleMap, RuntimeModuleMapping,
    },
    endpoint::{
        IoDirection, TraceCodeFrame, TraceCorrelation, TraceIoEvent, TraceIoReport,
        TraceMatchStatus, TracePacketRange,
    },
    evidence::SourceRange,
};
use std::error::Error;

mod scaling;
mod source_verification;

const NO_XREFS: &[u8] = b"[]";
type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const fn default_mapping() -> RuntimeModuleMapping {
    RuntimeModuleMapping {
        runtime_start: 0x7000_0000,
        runtime_end: 0x7000_0010,
        file_offset: 0x100,
    }
}

fn link_default(
    binary: &[u8],
    receipt: &AnalysisReceipt,
    module_map: &RuntimeModuleMap,
    trace: &TraceIoReport,
    correlations: &[TraceCorrelation],
    mapping_source_bytes: Option<&[u8]>,
    limits: CodeLinkLimits,
) -> TestResult<CodeLinkReport> {
    let doc_hash = l2_workbench::sha256(&serde_json::to_vec(module_map)?);
    let sources = CodeLinkSourceChecks {
        mapping_document_sha256: &doc_hash,
        binary_bytes: Some(binary),
        mapping_source_bytes,
    };
    Ok(artifact::link_code_to_trace(
        receipt,
        module_map,
        trace,
        correlations,
        &sources,
        limits,
    )?)
}

#[test]
fn relocated_stack_exact_packet_ranges_and_budget_omissions() -> TestResult {
    let binary = super::support::minimal_elf()?;
    let receipt = receipt_for(&binary)?;
    let map_src = b"00400000-00401000 r-xp 00000100 /sample/module\n";
    let map = one_mapping(&receipt, map_src, default_mapping());
    let (trace, corrs) = trace_evidence(Some(0x7000_0002), true);
    let doc_hash = l2_workbench::sha256(&serde_json::to_vec(&map)?);

    let report = link_default(
        &binary,
        &receipt,
        &map,
        &trace,
        &corrs,
        Some(map_src),
        CodeLinkLimits::default(),
    )?;
    let link = report.links.first().ok_or("frame link missing")?;
    let static_fn = receipt.functions.first().ok_or("static function missing")?;
    assert_eq!(
        (
            report.analysis_source_sha256.as_str(),
            report.source_verification.binary_source_verified,
            report.source_verification.mapping_source_verified,
            report.mapping_document_sha256.as_str(),
        ),
        (
            receipt.source_sha256.as_str(),
            true,
            true,
            doc_hash.as_str()
        )
    );
    assert_eq!(
        (
            link.status,
            link.instruction_pointer,
            link.mapped_file_offset,
            link.function_name.as_deref(),
            link.function_address,
            link.function_code_sha256.as_deref(),
            link.trace_source_range.source.as_str(),
            link.association,
        ),
        (
            CodeLinkStatus::FunctionMatchedWithPacketEvidence,
            Some(0x7000_0002),
            Some(0x102),
            Some("sample_handler"),
            Some(0x0040_0000),
            Some(static_fn.code_sha256.as_str()),
            trace.source_sha256.as_str(),
            "same_syscall_stack_context",
        )
    );
    assert_eq!(
        link.captured_ranges,
        corrs.first().ok_or("corr")?.captured_ranges
    );
    assert!(
        report
            .limitations
            .iter()
            .any(|l| l.contains("does not establish") && l.contains("caused"))
    );
    Ok(())
}

#[test]
fn code_link_output_budget_truncates_extra_frames() -> TestResult {
    let binary = super::support::minimal_elf()?;
    let receipt = receipt_for(&binary)?;
    let map_src = b"00400000-00401000 r-xp 00000100 /sample/module\n";
    let map = one_mapping(&receipt, map_src, default_mapping());
    let (mut trace, corrs) = trace_evidence(Some(0x7000_0002), true);
    // Output budget truncates extra frames and marks partial
    let frame = trace
        .events
        .first()
        .and_then(|e| e.frames.first())
        .cloned()
        .ok_or("frame")?;
    trace.events.first_mut().ok_or("event")?.frames.push(frame);
    let bounded = link_default(
        &binary,
        &receipt,
        &map,
        &trace,
        &corrs,
        None,
        CodeLinkLimits {
            max_mappings: 1,
            max_links: 1,
        },
    )?;
    assert_eq!(
        (bounded.links.len(), bounded.omitted_links, bounded.partial),
        (1, 1, true)
    );
    Ok(())
}

#[test]
fn link_status_classifications_for_mapping_identity_packets_and_overlap() -> TestResult {
    let binary = super::support::minimal_elf()?;
    let receipt = receipt_for(&binary)?;
    let (trace_ok, corr_ok) = trace_evidence(Some(0x7000_0002), true);
    let run = |r: &AnalysisReceipt,
               m: &RuntimeModuleMap,
               t: &TraceIoReport,
               c: &[TraceCorrelation],
               s: Option<&[u8]>| {
        link_default(&binary, r, m, t, c, s, CodeLinkLimits::default())
    };

    let src = b"two overlapping runtime mappings";
    let mut overlap = one_mapping(&receipt, src, default_mapping());
    overlap.mappings.push(RuntimeModuleMapping {
        runtime_start: 0x7000_0001,
        runtime_end: 0x7000_0011,
        file_offset: 0x100,
    });
    let rep = run(&receipt, &overlap, &trace_ok, &corr_ok, Some(src))?;
    let l = rep.links.first().ok_or("link")?;
    assert_eq!(
        (
            l.status,
            l.function_name.as_deref(),
            l.captured_ranges.len()
        ),
        (CodeLinkStatus::AmbiguousRuntimeMapping, None, 0)
    );

    let mut no_pid = one_mapping(&receipt, b"runtime map source", default_mapping());
    no_pid.process_id = None;
    let rep = run(&receipt, &no_pid, &trace_ok, &corr_ok, None)?;
    let l = rep.links.first().ok_or("link")?;
    assert_eq!(
        (
            l.status,
            l.function_name.as_deref(),
            l.captured_ranges.len()
        ),
        (CodeLinkStatus::ProcessIdentityUnavailable, None, 0)
    );

    let shifted = one_mapping(
        &receipt,
        b"runtime map source",
        RuntimeModuleMapping {
            file_offset: 0x108,
            ..default_mapping()
        },
    );
    let (t_off, c_off) = trace_evidence(Some(0x7000_0001), true);
    assert_eq!(
        run(&receipt, &shifted, &t_off, &c_off, None)?
            .links
            .first()
            .map(|x| x.status),
        Some(CodeLinkStatus::NoFunctionAtMappedOffset)
    );

    let (t_none, c_none) = trace_evidence(None, false);
    let rep = run(&receipt, &shifted, &t_none, &c_none, None)?;
    let l = rep.links.first().ok_or("link")?;
    assert_eq!(
        (l.status, l.captured_ranges.is_empty()),
        (CodeLinkStatus::MissingInstructionPointer, true)
    );

    let base_map = one_mapping(&receipt, b"runtime map source", default_mapping());
    let (t_unm, c_unm) = trace_evidence(Some(0x7000_0002), false);
    let rep = run(&receipt, &base_map, &t_unm, &c_unm, None)?;
    let l = rep.links.first().ok_or("link")?;
    assert_eq!(
        (l.status, l.captured_ranges.len(), l.trace_match_status),
        (
            CodeLinkStatus::FunctionMappedWithoutPacketMatch,
            0,
            Some(TraceMatchStatus::BytesNotObserved)
        )
    );
    Ok(())
}

#[test]
fn link_status_flags_ambiguous_static_function() -> TestResult {
    let binary = super::support::minimal_elf()?;
    let receipt = receipt_for(&binary)?;
    let (trace_ok, corr_ok) = trace_evidence(Some(0x7000_0002), true);
    let base_map = one_mapping(&receipt, b"runtime map source", default_mapping());
    let mut dup_receipt = receipt;
    let mut dup = dup_receipt.functions.first().ok_or("fn")?.clone();
    dup.name = "overlapping_handler".to_owned();
    dup_receipt.functions.push(dup);
    let rep = link_default(
        &binary,
        &dup_receipt,
        &base_map,
        &trace_ok,
        &corr_ok,
        None,
        CodeLinkLimits::default(),
    )?;
    let l = rep.links.first().ok_or("link")?;
    assert_eq!(
        (l.status, l.captured_ranges.is_empty()),
        (CodeLinkStatus::AmbiguousStaticFunction, true)
    );
    Ok(())
}

#[test]
fn rejects_hash_mismatches_and_overflowing_map_ranges() -> TestResult {
    let binary = super::support::minimal_elf()?;
    let receipt = receipt_for(&binary)?;
    let map = one_mapping(&receipt, b"runtime map source", default_mapping());
    let (trace, corr) = trace_evidence(Some(0x7000_0002), true);
    let doc_hash = l2_workbench::sha256(&serde_json::to_vec(&map)?);
    let link_err = |m: &RuntimeModuleMap,
                    t: &TraceIoReport,
                    c: &[TraceCorrelation],
                    h: &str,
                    bin: &[u8],
                    msrc: Option<&[u8]>| {
        let checks = CodeLinkSourceChecks {
            mapping_document_sha256: h,
            binary_bytes: Some(bin),
            mapping_source_bytes: msrc,
        };
        artifact::link_code_to_trace(&receipt, m, t, c, &checks, CodeLinkLimits::default())
    };

    let mut wrong_map = map.clone();
    wrong_map.binary_sha256 = l2_workbench::sha256(b"different module bytes");
    assert!(matches!(
        link_err(&wrong_map, &trace, &corr, &doc_hash, &binary, None),
        Err(CodeLinkError::BinaryHashMismatch)
    ));
    assert!(matches!(
        link_err(
            &map,
            &trace,
            &corr,
            &doc_hash,
            &binary,
            Some(b"a different raw map source")
        ),
        Err(CodeLinkError::MappingSourceHashMismatch)
    ));
    assert!(matches!(
        link_err(
            &map,
            &trace,
            &corr,
            &doc_hash,
            b"not the analyzed module",
            None
        ),
        Err(CodeLinkError::BinarySourceHashMismatch)
    ));

    let (t_max, c_max) = trace_evidence(Some(u64::MAX - 1), true);
    for bad_mapping in [
        RuntimeModuleMapping {
            runtime_start: 1,
            runtime_end: u64::MAX,
            file_offset: 2,
        },
        RuntimeModuleMapping {
            file_offset: u64::MAX - 2,
            ..default_mapping()
        },
    ] {
        let bad = one_mapping(&receipt, b"runtime map source", bad_mapping);
        let hash = l2_workbench::sha256(&serde_json::to_vec(&bad)?);
        assert!(matches!(
            link_err(&bad, &t_max, &c_max, &hash, &binary, None),
            Err(CodeLinkError::InvalidMapping { .. })
        ));
    }
    Ok(())
}

fn receipt_for(binary: &[u8]) -> TestResult<AnalysisReceipt> {
    Ok(artifact::import_r2_json(
        binary,
        &l2_workbench::sha256(binary),
        "6.2.2",
        b"[]",
        br#"[{"addr":4194304,"name":"sample_handler","size":8}]"#,
        NO_XREFS,
        NO_XREFS,
    )?)
}

fn one_mapping(
    receipt: &AnalysisReceipt,
    mapping_source: &[u8],
    mapping: RuntimeModuleMapping,
) -> RuntimeModuleMap {
    RuntimeModuleMap {
        binary_sha256: receipt.source_sha256.clone(),
        mapping_source_sha256: l2_workbench::sha256(mapping_source),
        process_id: Some(1_234),
        mappings: vec![mapping],
    }
}

fn trace_evidence(
    instruction_pointer: Option<u64>,
    exact_packet_match: bool,
) -> (TraceIoReport, Vec<TraceCorrelation>) {
    let trace_source = format!("sha256:{}", l2_workbench::sha256(b"observed syscall trace"));
    let event_source = SourceRange {
        source: trace_source.clone(),
        packet: None,
        offset: 0,
        length: 91,
    };
    let event = TraceIoEvent {
        pid: Some(1_234),
        syscall: "sendto".to_owned(),
        fd: Some(5),
        direction: IoDirection::OutOfProcess,
        socket: None,
        bytes: b"network payload".to_vec(),
        bytes_complete: true,
        frames: vec![TraceCodeFrame {
            module: Some("/sample/module".to_owned()),
            symbol: Some("sample_handler".to_owned()),
            symbol_offset: Some(2),
            instruction_pointer,
            raw: "> /sample/module(sample_handler+0x2) [0x70000002]".to_owned(),
            source_range: SourceRange {
                source: trace_source.clone(),
                packet: None,
                offset: 36,
                length: 54,
            },
        }],
        return_value: Some(15),
        source_range: event_source.clone(),
        data_source_range: None,
    };
    let correlation = TraceCorrelation {
        trace_source_range: event_source,
        status: if exact_packet_match {
            TraceMatchStatus::ExactUniqueMatch
        } else {
            TraceMatchStatus::BytesNotObserved
        },
        candidate_count: u64::from(exact_packet_match),
        captured_ranges: if exact_packet_match {
            vec![TracePacketRange {
                source: "sha256:capture-source".to_owned(),
                packet: 7,
                offset: 128,
                length: 15,
            }]
        } else {
            Vec::new()
        },
        explanation: "fixture syscall match state".to_owned(),
    };
    (
        TraceIoReport {
            source_sha256: trace_source,
            source_length: 91,
            events: vec![event],
            incomplete_events: 0,
            unsupported_io_lines: 0,
            omitted_stack_frames: 0,
            omitted_events: 0,
            ignored_lines: 0,
            complete: true,
            stack_frames_observed: true,
            limitations: Vec::new(),
        },
        vec![correlation],
    )
}
