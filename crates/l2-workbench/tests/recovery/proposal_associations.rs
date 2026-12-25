use super::{TestResult, b64, policy_with, recipe};
use l2_workbench::{
    derivation::{
        Base64Alphabet, Base64Padding, DerivationError, DerivationLimits, Operation, Recipe,
    },
    recovery::{
        RecoveryCoordinator, RecoveryError, RecoveryResource, RecoveryTask,
        TransformProposalAssociationOutcome as Out, proposals,
    },
};

fn coord(max_assoc: usize) -> RecoveryCoordinator {
    RecoveryCoordinator::new(policy_with(|r| {
        r.max_transform_proposal_associations = max_assoc;
    }))
}

fn hex_and_b64() -> (Recipe, Recipe) {
    (
        recipe(Operation::HexDecode {}),
        recipe(b64(Base64Alphabet::Standard, Base64Padding::Required)),
    )
}

fn identity_len(rec: &Recipe) -> TestResult<usize> {
    Ok(serde_json::to_vec(&RecoveryTask::Transform(rec.clone()))?.len())
}

#[test]
fn transform_proposal_associations_accept_exact_limit() {
    let mut c = coord(2);
    let (hex, base64) = hex_and_b64();
    assert_eq!(
        c.admit_transform_proposal_association(10, &hex),
        Ok(Out::Admitted)
    );
    assert_eq!(
        c.admit_transform_proposal_association(10, &base64),
        Ok(Out::Admitted)
    );
    assert_eq!(
        (
            c.transform_proposal_associations_charged(),
            c.remaining_transform_proposal_associations()
        ),
        (2, 0)
    );
}

#[test]
fn transform_proposal_identity_bytes_are_metered_and_exhaustion_is_atomic() -> TestResult {
    let (hex, base64) = hex_and_b64();
    let (hex_bytes, b64_bytes) = (identity_len(&hex)?, identity_len(&base64)?);
    let mut c = RecoveryCoordinator::new(policy_with(|r| {
        r.max_transform_proposal_associations = 8;
        r.max_transform_proposal_identity_bytes = hex_bytes;
    }));
    assert_eq!(
        c.admit_transform_proposal_association(10, &hex)?,
        Out::Admitted
    );
    assert_eq!(
        c.admit_transform_proposal_association(10, &hex)?,
        Out::AlreadyRetained
    );
    assert_eq!(
        (
            c.transform_proposal_identity_bytes_charged(),
            c.remaining_transform_proposal_identity_bytes()
        ),
        (hex_bytes, 0)
    );
    assert_eq!(
        c.admit_transform_proposal_association(10, &base64)?,
        Out::ResourceExhausted {
            resource: RecoveryResource::TransformProposalIdentityBytes,
            limit: hex_bytes,
            used: hex_bytes,
            requested: b64_bytes,
        }
    );
    assert_eq!(
        (
            c.transform_proposal_associations_charged(),
            c.transform_proposal_identity_bytes_charged()
        ),
        (1, hex_bytes)
    );
    Ok(())
}

#[test]
fn seven_canonical_transform_proposals_fit_the_exact_identity_budget() -> TestResult {
    let recipes: Vec<_> = proposals::transform_proposal_operations()
        .map(recipe)
        .collect();
    assert_eq!(recipes.len(), proposals::TRANSFORM_PROPOSAL_OPERATION_COUNT);
    let mut identity_bytes = 0_usize;
    for rec in &recipes {
        identity_bytes = identity_bytes
            .checked_add(identity_len(rec)?)
            .ok_or_else(|| std::io::Error::other("seven proposal identity sizes overflowed"))?;
    }
    let mut c = RecoveryCoordinator::new(policy_with(|r| {
        r.max_transform_proposal_associations = recipes.len();
        r.max_transform_proposal_identity_bytes = identity_bytes;
    }));
    for rec in &recipes {
        assert_eq!(
            c.admit_transform_proposal_association(10, rec)?,
            Out::Admitted
        );
    }
    assert_eq!(
        (
            c.transform_proposal_associations_charged(),
            c.transform_proposal_identity_bytes_charged(),
            c.remaining_transform_proposal_identity_bytes()
        ),
        (recipes.len(), identity_bytes, 0)
    );
    Ok(())
}

#[test]
fn oversized_transform_proposal_recipe_is_rejected_before_identity_encoding() {
    let lim = DerivationLimits::default();
    let oversized = Recipe {
        steps: vec![Operation::HexDecode {}; lim.max_steps + 1],
        constraints: Vec::new(),
    };
    let mut c = coord(8);
    assert_eq!(
        c.admit_transform_proposal_association(10, &oversized),
        Err(RecoveryError::InvalidTaskIdentity(
            DerivationError::TooManySteps {
                count: lim.max_steps + 1,
                limit: lim.max_steps
            }
        ))
    );
    assert_eq!(
        (
            c.transform_proposal_associations_charged(),
            c.transform_proposal_identity_bytes_charged()
        ),
        (0, 0)
    );
}

#[test]
fn exhausted_transform_proposal_association_does_not_increment_charge() {
    let mut c = coord(1);
    let (hex, base64) = hex_and_b64();
    assert_eq!(
        c.admit_transform_proposal_association(10, &hex),
        Ok(Out::Admitted)
    );
    assert_eq!(
        c.admit_transform_proposal_association(10, &base64),
        Ok(Out::ResourceExhausted {
            resource: RecoveryResource::TransformProposalAssociations,
            limit: 1,
            used: 1,
            requested: 1
        })
    );
    assert_eq!(
        (
            c.transform_proposal_associations_charged(),
            c.remaining_transform_proposal_associations()
        ),
        (1, 0)
    );
}

#[test]
fn transform_proposal_association_accounting_is_unique_and_deterministic() {
    let (hex, base64) = hex_and_b64();
    let other_hex = recipe(Operation::HexDecode {});
    let (mut first, mut second) = (coord(4), coord(4));
    let orders = [
        (
            &mut first,
            [
                (10, &hex, Out::Admitted),
                (10, &other_hex, Out::AlreadyRetained),
                (11, &hex, Out::Admitted),
                (10, &base64, Out::Admitted),
            ],
        ),
        (
            &mut second,
            [
                (10, &base64, Out::Admitted),
                (11, &hex, Out::Admitted),
                (10, &hex, Out::Admitted),
                (10, &other_hex, Out::AlreadyRetained),
            ],
        ),
    ];
    for (c, items) in orders {
        for (report_id, rec, expected) in items {
            assert_eq!(
                c.admit_transform_proposal_association(report_id, rec),
                Ok(expected)
            );
        }
    }
    assert_eq!(
        (
            first.transform_proposal_associations_charged(),
            second.transform_proposal_associations_charged(),
            first.remaining_transform_proposal_associations(),
            second.remaining_transform_proposal_associations()
        ),
        (3, 3, 1, 1)
    );
}
