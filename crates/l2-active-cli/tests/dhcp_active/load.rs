use super::load_status;

#[test]
fn load_status_never_overclaims_an_incomplete_sequence() {
    assert_eq!(load_status(3, 4, false), "transmission_incomplete");
    assert_eq!(load_status(4, 4, false), "sequence_submitted");
    assert_eq!(load_status(4, 4, true), "offers_observed");
}
