use super::{CaseLimitationOrigin, LimitationSpool};
use std::{error::Error, fs::File};

#[test]
fn case_reasons_keep_distinct_ordinals_and_singleton_context() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempdir()?;
    let mut spool = LimitationSpool::new(temporary.path())?;
    let static_message = "Capture order and header addresses do not establish ownership, delivery, causality, or malicious intent";
    let actual_omission = "1 capture record was omitted after the retention budget; later absence and event chains are unresolved";
    let source_context = "Source sha256:0000000000000000000000000000000000000000000000000000000000000000 acquisition quality is unverified (authority: absent); packet timestamps are unavailable for this Case";

    spool.push_case_limitation(1, CaseLimitationOrigin::Flow(4), static_message)?;
    spool.push_case_limitation(2, CaseLimitationOrigin::Flow(7), static_message)?;
    spool.push_case_limitation(
        3,
        CaseLimitationOrigin::Cohort("IP-pair cohort flows [4, 7]"),
        static_message,
    )?;
    spool.push_case_limitation(1, CaseLimitationOrigin::Flow(4), actual_omission)?;
    spool.push_case_limitation(2, CaseLimitationOrigin::Flow(7), actual_omission)?;
    spool.push_case_limitation(1, CaseLimitationOrigin::Flow(4), source_context)?;
    // A restored case can contain the same statement twice
    spool.push_case_limitation(2, CaseLimitationOrigin::Flow(7), actual_omission)?;

    let mut output = File::create(temporary.path().join("limitations.txt"))?;
    spool.write_to(&mut output)?;
    let report = std::fs::read_to_string(temporary.path().join("limitations.txt"))?;
    spool.remove()?;

    assert_eq!(report.matches(static_message).count(), 1, "{report}");
    assert!(
        report.contains(&format!("3 observations: {static_message}")),
        "{report}"
    );
    assert!(
        report.contains("Case ordinals: 1-3 (2 flow, 1 cohort)"),
        "{report}"
    );
    assert_eq!(report.matches(actual_omission).count(), 1, "{report}");
    assert!(
        report.contains(&format!("3 observations: {actual_omission}")),
        "{report}"
    );
    assert!(report.contains("Case ordinals: 1-2"), "{report}");
    assert!(
        report.contains(&format!("- Flow 4: {source_context}")),
        "{report}"
    );
    Ok(())
}

#[test]
fn bounded_cohort_diagnostic_keeps_the_blocker_and_report() -> Result<(), Box<dyn Error>> {
    use crate::workbench::RecoveryOmission;
    let temporary = tempfile::tempdir()?;
    let mut spool = LimitationSpool::new(temporary.path())?;
    let reason = "application_pending_evidence";
    let omission = RecoveryOmission::RelationalTransformAnalysis {
        source_id: format!("sha256:{}", "e".repeat(64)),
        report_node_id: Some(4096),
        application_coverage_complete: Some(false),
        sessions_available: 24,
        omitted_sessions: 0,
        omitted_samples: 0,
        omitted_rules: 0,
        candidate_limit_remaining: 65_500,
        locator_candidate_limit_remaining: 8192,
        work_bytes_remaining: 1_000_000_000,
        input_coverage_complete: true,
        search_exhaustive_within_plan: false,
        report_details_complete: false,
        reason: Some(reason.into()),
    };
    let label = super::collection::cohort_label((100..124).map(i64::from));
    assert!(label.contains("18 more"));
    spool.push(
        None,
        format!("{label}: Default recovery omission: {omission}"),
    )?;
    let path = temporary.path().join("limitations.txt");
    spool.write_to(&mut File::create(&path)?)?;
    let report = std::fs::read_to_string(path)?;
    for field in ["report node 4096", "application incomplete", reason] {
        assert!(report.contains(field), "missing {field} in {report}");
    }
    Ok(())
}

#[test]
fn recovery_omissions_precede_grouped_case_observations() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let mut spool = LimitationSpool::new(directory.path())?;
    let caution = "Repeated interpretation caveat";
    spool.push_case_limitation(1, CaseLimitationOrigin::Flow(32), caution)?;
    spool.push_with_impact(None, "scope note".into(), false)?;
    spool.push_case_limitation(2, CaseLimitationOrigin::Flow(54), caution)?;
    spool.push_case_limitation(
        5,
        CaseLimitationOrigin::Cohort("IP-pair cohort flows [32, 54]"),
        caution,
    )?;
    spool.push(Some(54), "Default recovery omission: input skipped".into())?;
    let mut output = Vec::new();
    spool.write_to(&mut output)?;
    let report = String::from_utf8(output)?;
    assert_eq!(spool.blocking_count, 1);
    assert_eq!(report.matches(caution).count(), 1, "{report}");
    let blocker = report
        .find("Flow 54: Default recovery omission")
        .ok_or("missing omission")?;
    assert!(blocker < report.find("scope note").ok_or("missing scope")?);
    assert!(blocker < report.find(caution).ok_or("missing caution")?);
    assert!(report.contains("Case ordinals: 1-2, 5"), "{report}");
    Ok(())
}
