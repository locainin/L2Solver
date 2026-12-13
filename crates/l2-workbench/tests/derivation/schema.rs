use super::support::TestResult;
use l2_workbench::derivation::{Constraint, DerivationStatus, Operation, Recipe, run};

#[test]
fn recipe_deserialization_and_round_trips() -> TestResult {
    let xor: Recipe = serde_json::from_str(
        r#"{"steps":[{"kind":"xor_repeat","key":[1,2],"offset":1}],"constraints":[]}"#,
    )?;
    assert!(matches!(
        xor.steps.first(),
        Some(Operation::XorRepeat { key, offset }) if key == &[1, 2] && *offset == 1
    ));
    assert_eq!(run(&[0x10], &xor)?.output, [0x12]);

    let slice: Recipe = serde_json::from_str(
        r#"{"steps":[{"kind":"slice","start":1,"length":2}],"constraints":[]}"#,
    )?;
    assert_eq!(run(b"abcd", &slice)?.output, b"bc");
    assert_eq!(
        serde_json::to_value(&slice)?.pointer("/steps/0/length"),
        Some(&serde_json::json!(2))
    );

    let scrypt: Recipe = serde_json::from_str(
        r#"{"steps":[{"kind":"scrypt_derive","salt":[],"log_n":4,"r":1,"p":1,"output_length":64}],"constraints":[]}"#,
    )?;
    let scrypt_report = run(b"", &scrypt)?;
    assert_eq!(scrypt_report.output.len(), 64);
    assert_eq!(scrypt_report.status, DerivationStatus::Completed);

    let bits: Recipe = serde_json::from_str(
        r#"{"steps":[{"kind":"select_bits","indices":[0,7,8],"bits_per_byte":3}],"constraints":[]}"#,
    )?;
    let round_tripped: Recipe = serde_json::from_str(&serde_json::to_string(&bits)?)?;
    assert_eq!(round_tripped, bits);
    assert_eq!(
        run(&[0b1000_0001, 0b0000_0000], &round_tripped)?.output,
        [0b110]
    );
    Ok(())
}

#[test]
fn schema_rejects_unapplied_fields() {
    for input in [
        r#"{"steps":[{"kind":"reverse","guess_key":true}],"constraints":[]}"#,
        r#"{"steps":[{"kind":"xor_repeat","key":[1],"offset":0,"guess_key":true}],"constraints":[]}"#,
        r#"{"steps":[],"constraints":[],"unexpected":true}"#,
    ] {
        assert!(serde_json::from_str::<Recipe>(input).is_err());
    }
    for input in [
        r#"{"kind":"utf8","guess_encoding":true}"#,
        r#"{"kind":"json","repair":true}"#,
    ] {
        assert!(serde_json::from_str::<Constraint>(input).is_err());
    }
}
