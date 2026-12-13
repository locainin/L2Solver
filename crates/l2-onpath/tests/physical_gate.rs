use std::error::Error;

use l2_onpath::{
    AssessmentPlan, AssessmentSession, AssessmentStatus, BudgetTimebase, ClockDomainId, catalog,
    descriptor,
};

#[test]
fn physical_gate() -> Result<(), Box<dyn Error>> {
    let mut plan = AssessmentPlan::for_replay([0x11; 16])?;
    for item in catalog() {
        plan.add_check(item.kind())?;
    }
    let timebase = BudgetTimebase::new(ClockDomainId::new([0x77; 16])?, 1)?;
    let session = AssessmentSession::new(&plan, timebase);
    let report = session.evaluate();
    for item in report.results() {
        assert!(descriptor(item.check()).physical_integration_gated());
        assert_eq!(item.status(), AssessmentStatus::Inconclusive);
        assert!(!item.defensible_evidence());
        assert!(
            item.limitations()
                .iter()
                .any(|text| text.contains("physical qualification")),
            "missing physical qualification: {:?}",
            item.check()
        );
    }
    Ok(())
}
