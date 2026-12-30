use super::{TestResult, b64};
use l2_workbench::{
    derivation::{Base64Alphabet, Base64Padding, DerivationStatus, Operation, run},
    protocol::ByteRange,
    recovery::{
        proposals::{TransformProposalBudget, propose_transforms},
        regions::{
            RegionCue, RegionCueOrigin, TransformRegion, TransformRegionLimits,
            propose_region_transforms, transform_region_scan_work_bound,
        },
    },
};

const STD_B64: Operation = b64(Base64Alphabet::Standard, Base64Padding::Required);
const BUDGET: TransformProposalBudget = TransformProposalBudget {
    max_candidates: 7,
    max_reports: 7,
};

const fn limits() -> TransformRegionLimits {
    TransformRegionLimits {
        max_scan_bytes: 1024,
        max_cues: 32,
        max_regions: 16,
        max_region_bytes: 256,
        max_total_region_bytes: 1024,
    }
}

fn limits_with(f: impl FnOnce(&mut TransformRegionLimits)) -> TransformRegionLimits {
    let mut l = limits();
    f(&mut l);
    l
}

fn has_b64(region: &TransformRegion) -> bool {
    region
        .proposal_report
        .proposals
        .iter()
        .any(|p| p.recipe.steps.last() == Some(&STD_B64))
}

#[test]
fn bounded_region_proposal_decodes_payload_between_binary_headers_and_trailers() -> TestResult {
    let mut input = b"\x01\x02:".to_vec();
    let start = input.len();
    input.extend_from_slice(b"SGVsbG8=");
    let end = input.len();
    input.extend_from_slice(b":\xfe\x03");
    let original = input.clone();

    let whole = propose_transforms(&input, BUDGET);
    assert!(whole.proposals.iter().all(|p| {
        p.recipe
            .steps
            .iter()
            .all(|op| !matches!(op, Operation::Slice { .. }))
    }));
    assert!(
        !whole
            .proposals
            .iter()
            .any(|p| p.recipe.steps.contains(&STD_B64))
    );

    let report = propose_region_transforms(&input, &[], limits(), BUDGET);
    let region = report
        .regions
        .iter()
        .find(|r| r.range == ByteRange { start, end })
        .ok_or("maximal Base64 run should be retained at its exact source range")?;
    let proposal = region
        .proposal_report
        .proposals
        .iter()
        .find(|p| p.recipe.steps.last() == Some(&STD_B64))
        .ok_or("complete Base64 payload should have one canonical decode recipe")?;
    assert!(
        matches!(proposal.recipe.steps.first(), Some(Operation::Slice { start: s, length: Some(len) }) if *s == start && *len == end - start)
    );

    let derived = run(&input, &proposal.recipe)?;
    assert_eq!(
        (derived.status, derived.output.as_slice()),
        (DerivationStatus::Completed, b"Hello".as_slice())
    );
    assert_eq!(
        input, original,
        "region proposals must keep source bytes immutable"
    );
    Ok(())
}

#[test]
fn explicit_record_boundary_cue_is_retained_with_exact_offsets() -> TestResult {
    let input = b"\x01header\x02SGVsbG8=\x03trailer\x04";
    let start = input
        .windows(8)
        .position(|w| w == b"SGVsbG8=")
        .ok_or("fixture contains the encoded payload")?;
    let cue = RegionCue {
        range: ByteRange {
            start,
            end: start + 8,
        },
        origin: RegionCueOrigin::RecordBoundary { message_index: 7 },
    };
    let report = propose_region_transforms(input, std::slice::from_ref(&cue), limits(), BUDGET);
    let region = report
        .regions
        .iter()
        .find(|r| r.range == cue.range)
        .ok_or("explicit record boundary should produce a bounded region")?;
    assert!(region.cue_origins.contains(&cue.origin) && has_b64(region));
    Ok(())
}

#[test]
fn encoded_payload_ranges_follow_different_header_and_trailer_lengths() {
    let payload = b"SGVsbG8=";
    for (hdr, trl) in [
        (b"\x01:".as_slice(), b":\xfe".as_slice()),
        (b"\x02\x03prefix\xff:", b":trailer\x00\x04"),
    ] {
        let input = [hdr, payload, trl].concat();
        let range = ByteRange {
            start: hdr.len(),
            end: hdr.len() + payload.len(),
        };
        let report = propose_region_transforms(&input, &[], limits(), BUDGET);
        assert!(
            report
                .regions
                .iter()
                .any(|r| r.range == range && has_b64(r))
        );
    }
}

#[test]
fn whole_buffer_encoding_run_is_assessed_only_by_the_existing_whole_input_path() {
    let input = b"ZGVhZA==";
    assert_ne!(propose_transforms(input, BUDGET).proposals, []);
    let region_report = propose_region_transforms(input, &[], limits(), BUDGET);
    assert!(region_report.regions.is_empty() && region_report.coverage.complete);
}

#[test]
fn malformed_maximal_run_is_not_repaired_or_split_into_substrings() {
    let input = b"\xffSGVsbG8=bad\xfe";
    let report = propose_region_transforms(input, &[], limits(), BUDGET);
    assert!(report.regions.iter().all(|r| !has_b64(r)));
    assert!(report.regions.iter().any(|r| r.range
        == ByteRange {
            start: 1,
            end: input.len() - 1
        }));
}

#[test]
fn region_count_and_scan_limits_report_incomplete_coverage() {
    let many_runs = [b"SGVsbG8=".as_slice(); 5].join(&0xff_u8);
    for input in [many_runs.as_slice(), b"x|SGVsbG8=|one|V29ybGQ=|two"] {
        let report =
            propose_region_transforms(input, &[], limits_with(|l| l.max_regions = 2), BUDGET);
        assert_eq!(report.regions.len(), 2);
        assert!(report.coverage.omissions.regions > 0 && !report.coverage.complete);
    }
    let scan = propose_region_transforms(
        &[b'A'; 128],
        &[],
        limits_with(|l| l.max_scan_bytes = 32),
        BUDGET,
    );
    assert!(
        scan.regions.is_empty()
            && scan.coverage.omissions.scan_bytes > 0
            && !scan.coverage.complete
    );
}

#[test]
fn explicit_ranges_cannot_exceed_per_region_or_aggregate_budgets() -> TestResult {
    let input = b"SGVsbG8=;V29ybGQ=";
    let cues = [
        RegionCue {
            range: ByteRange { start: 0, end: 8 },
            origin: RegionCueOrigin::RecognizedOffset { signature_index: 0 },
        },
        RegionCue {
            range: ByteRange { start: 9, end: 17 },
            origin: RegionCueOrigin::RecognizedOffset { signature_index: 1 },
        },
    ];
    let (first, second) = (
        cues.first().ok_or("first cue")?,
        cues.get(1).ok_or("second cue")?,
    );

    let report = propose_region_transforms(
        input,
        &cues,
        limits_with(|l| l.max_total_region_bytes = 8),
        BUDGET,
    );
    assert_eq!(report.regions.len(), 1);
    assert_eq!(
        report
            .regions
            .first()
            .ok_or("first cue should be retained")?
            .range,
        first.range
    );
    assert_eq!(
        report.coverage.omissions.region_bytes,
        second.range.end - second.range.start
    );
    assert!(!report.coverage.complete);

    let per = propose_region_transforms(
        input,
        std::slice::from_ref(first),
        limits_with(|l| {
            l.max_region_bytes = 4;
            l.max_scan_bytes = 0;
        }),
        BUDGET,
    );
    assert_eq!(
        (per.regions.len(), per.coverage.omissions.region_bytes),
        (0, 8)
    );
    Ok(())
}

#[test]
fn region_work_bound_covers_scan_cues_and_all_retained_syntax_passes() {
    let bounded = TransformRegionLimits {
        max_scan_bytes: 100,
        max_cues: 4,
        max_regions: 3,
        max_region_bytes: 50,
        max_total_region_bytes: 200,
    };
    assert_eq!(transform_region_scan_work_bound(bounded), Some(1_622));
}

#[test]
fn frame_screen_preserves_recipe_order_and_omissions() {
    let mut binary = Vec::new();
    for byte in 0..=u8::MAX {
        binary.push(byte);
        compare_screen(&binary, BUDGET);
        compare_screen(&[byte], BUDGET);
    }
    for input in [
        b"".as_slice(),
        b"0000",
        b":Zg==:AAAA:-_8_:1234:",
        b":a:b:c:d:e:f:g:h:i:j:k:l:m:n:o:p:q:r:00:11:",
        b"\x1f\x8b\x08\0\0\0\0\0\0\0",
        b"\x01\t\x78\x9c\t\x02",
        b"\nAAAA\r:BBBB\r:CCCC\r\n",
    ] {
        for max_candidates in [0, 1, 7] {
            compare_screen(
                input,
                TransformProposalBudget {
                    max_candidates,
                    max_reports: 0,
                },
            );
        }
    }
}

fn compare_screen(input: &[u8], budget: TransformProposalBudget) {
    let whole = propose_transforms(input, budget);
    let regions = propose_region_transforms(
        input,
        &[],
        TransformRegionLimits::for_input(input.len()),
        budget,
    );
    let mut omitted = whole.omissions.candidates;
    let mut recipes = whole
        .proposals
        .into_iter()
        .map(|p| p.recipe)
        .collect::<Vec<_>>();
    for region in regions.regions {
        omitted += region.proposal_report.omissions.candidates;
        recipes.extend(
            region
                .proposal_report
                .proposals
                .into_iter()
                .map(|p| p.recipe),
        );
    }
    let screen = l2_workbench::recovery::regions::screen_transform_recipes(input, budget);
    assert_eq!(screen.recipes, recipes);
    assert_eq!(screen.coverage, regions.coverage);
    assert_eq!(screen.omitted_candidates, omitted);
}
