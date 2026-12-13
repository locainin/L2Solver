use super::common::{TestResult, opt, verify_budget_command};
use l2_cli::arguments::WorkbenchCommand;
use l2_workbench::artifact::{
    MAX_PIXEL_REACHABILITY_REPORT_BYTES, MAX_PNG_PIXELS, PixelReachabilityLimits, PngPixelLimits,
    ReachableRgbLimits,
};

#[test]
fn numeric_defaults_zero_rejection_and_help() -> TestResult {
    let (png, en, an) = (
        PngPixelLimits::default(),
        ReachableRgbLimits::default(),
        PixelReachabilityLimits::default(),
    );
    verify_budget_command(&["image-reachability", "case.json", "--node", "1"], |cmd| {
        let WorkbenchCommand::ImageReachability(o) = cmd else {
            return Err("image reachability command was not selected".into());
        };
        Ok(vec![
            (
                opt("--minimum-blank-column-gap", 1),
                o.minimum_blank_column_gap.to_string(),
            ),
            (
                opt("--max-input-bytes", png.max_input_bytes),
                o.max_input_bytes.to_string(),
            ),
            (opt("--max-width", png.max_width), o.max_width.to_string()),
            (
                opt("--max-height", png.max_height),
                o.max_height.to_string(),
            ),
            (
                opt("--max-pixels", png.max_pixels),
                o.max_pixels.to_string(),
            ),
            (
                opt("--max-pixel-bytes", png.max_pixel_bytes),
                o.max_pixel_bytes.to_string(),
            ),
            (
                opt("--max-decode-work-bytes", png.max_work_buffer_bytes),
                o.max_decode_work_bytes.to_string(),
            ),
            (
                opt("--max-decoder-memory-bytes", png.max_decoder_memory_bytes),
                o.max_decoder_memory_bytes.to_string(),
            ),
            (
                opt("--max-conversion-samples", en.max_conversion_samples),
                o.max_conversion_samples.to_string(),
            ),
            (
                opt("--max-reachable-set-bytes", en.max_set_bytes),
                o.max_reachable_set_bytes.to_string(),
            ),
            (
                opt("--max-analysis-work-bytes", an.max_work_bytes),
                o.max_analysis_work_bytes.to_string(),
            ),
            (
                opt("--max-report-bytes", an.max_report_bytes),
                o.max_report_bytes.to_string(),
            ),
            (
                opt("--max-receipt-bytes", MAX_PIXEL_REACHABILITY_REPORT_BYTES),
                o.max_receipt_bytes.to_string(),
            ),
            (
                opt("--max-mask-bytes", MAX_PNG_PIXELS + 64),
                o.max_mask_bytes.to_string(),
            ),
        ])
    })
}
