use super::{application_work, json};

#[test]
fn retry_work_excludes_inference_charged_during_search() -> Result<(), Box<dyn std::error::Error>> {
    let report = json!({
        "aggregate_parser_checks":[{"parser_work_bytes":7}],
        "application_evidence_checks":[
            {"details":{"work_bytes":28,"full_inference_deferred":false,"primary_header_assessment":{},
                "full_inference_fallback":{"attempted":true,"work_bytes":23}}},
            {"details":{"full_inference_fallback":{"attempted":true,
                "admitted_work_bytes":17,"work_bytes":11}}}
        ]
    });
    assert_eq!(application_work(&report)?, 18);
    Ok(())
}
