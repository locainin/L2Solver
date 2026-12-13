use std::error::Error;

use l2_onpath::{
    AddressFamily, AssessmentStatus, Budget, BudgetError, CheckKind, MAX_BYTE_BUDGET,
    MAX_DURATION_BUDGET_MILLIS, MAX_PACKET_BUDGET, ModelError, PlanError, ReceiptError,
    SessionError,
};

#[test]
fn budgets_enforce_zero_and_upper_limits() -> Result<(), BudgetError> {
    assert!(Budget::new(1, 1, 1).is_ok());
    let budget = Budget::new(
        MAX_PACKET_BUDGET,
        MAX_BYTE_BUDGET,
        MAX_DURATION_BUDGET_MILLIS,
    )?;
    assert_eq!(
        (budget.packets(), budget.bytes(), budget.duration_millis()),
        (
            MAX_PACKET_BUDGET,
            MAX_BYTE_BUDGET,
            MAX_DURATION_BUDGET_MILLIS
        )
    );

    for (p, b, d, expected) in [
        (0, 1, 1, BudgetError::ZeroPackets),
        (1, 0, 1, BudgetError::ZeroBytes),
        (1, 1, 0, BudgetError::ZeroDuration),
        (
            MAX_PACKET_BUDGET + 1,
            MAX_BYTE_BUDGET,
            MAX_DURATION_BUDGET_MILLIS,
            BudgetError::PacketsExceeded {
                value: MAX_PACKET_BUDGET + 1,
                maximum: MAX_PACKET_BUDGET,
            },
        ),
        (
            MAX_PACKET_BUDGET,
            MAX_BYTE_BUDGET + 1,
            MAX_DURATION_BUDGET_MILLIS,
            BudgetError::BytesExceeded {
                value: MAX_BYTE_BUDGET + 1,
                maximum: MAX_BYTE_BUDGET,
            },
        ),
        (
            MAX_PACKET_BUDGET,
            MAX_BYTE_BUDGET,
            MAX_DURATION_BUDGET_MILLIS + 1,
            BudgetError::DurationExceeded {
                value: MAX_DURATION_BUDGET_MILLIS + 1,
                maximum: MAX_DURATION_BUDGET_MILLIS,
            },
        ),
    ] {
        assert_eq!(Budget::new(p, b, d), Err(expected));
    }
    Ok(())
}

#[test]
fn labels_and_error_diagnostics() {
    for (actual, expected) in [
        (
            CheckKind::ArpSpoofSusceptibility.as_str(),
            "arp-spoof-susceptibility",
        ),
        (CheckKind::Dhcpv6Guard.as_str(), "dhcpv6-guard"),
        (
            CheckKind::DisruptiveCamProtection.as_str(),
            "disruptive-cam-protection",
        ),
        (AssessmentStatus::Protected.as_str(), "protected"),
    ] {
        assert_eq!(actual, expected);
    }

    for (actual, expected) in [
        (
            ModelError::ZeroIdentity.to_string(),
            "on-path identity must not be all zeroes",
        ),
        (
            BudgetError::ZeroPackets.to_string(),
            "packet budget must be nonzero",
        ),
        (
            PlanError::WrongFamily {
                check: CheckKind::ArpSpoofSusceptibility,
                family: AddressFamily::Ipv6,
            }
            .to_string(),
            "check ArpSpoofSusceptibility cannot target Ipv6",
        ),
        (
            ReceiptError::WrongFamily {
                expected: AddressFamily::Ipv4,
                actual: AddressFamily::Ipv6,
            }
            .to_string(),
            "receipt family is Ipv6, expected Ipv4",
        ),
        (
            SessionError::PrecheckIncomplete.to_string(),
            "precheck did not complete cleanly",
        ),
    ] {
        assert_eq!(actual, expected);
    }
    assert!(Error::source(&PlanError::Model(ModelError::ZeroIdentity)).is_some());
    assert!(Error::source(&PlanError::InvalidRunId).is_none());
    assert!(Error::source(&SessionError::Receipt(ReceiptError::WrongRun)).is_some());
    assert!(Error::source(&SessionError::PrecheckIncomplete).is_none());
}
