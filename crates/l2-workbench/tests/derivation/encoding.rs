use super::support::{TestResult, base64_decode, run_step, run_steps, step_status};
use l2_workbench::derivation::{
    Base64Alphabet, Base64Padding, DerivationStatus, HexCase, Operation, StepStatus,
};

#[test]
fn hex_encodes_case_exact_bytes() -> TestResult {
    let report = run_steps(
        b"A\xff",
        vec![
            Operation::HexEncode {
                case: HexCase::Upper,
            },
            Operation::HexDecode {},
        ],
    )?;
    let input_hash = l2_workbench::sha256(b"A\xff");
    let encoded_hash = l2_workbench::sha256(b"41FF");
    assert_eq!(report.status, DerivationStatus::Completed);
    assert_eq!(report.output, b"A\xff");
    assert_eq!(report.output_sha256, input_hash);
    let first = report.steps.first().ok_or("missing first step")?;
    assert_eq!(
        first.operation,
        Operation::HexEncode {
            case: HexCase::Upper
        }
    );
    assert_eq!(
        (first.input_length, first.output_length),
        (Some(2), Some(4))
    );
    assert_eq!(first.input_sha256.as_deref(), Some(input_hash.as_str()));
    assert_eq!(first.output_sha256.as_deref(), Some(encoded_hash.as_str()));
    assert!(matches!(step_status(&report, 0), Some(StepStatus::Applied)));
    assert!(matches!(step_status(&report, 1), Some(StepStatus::Applied)));
    Ok(())
}

#[test]
fn malformed_hex_recipe_input() -> TestResult {
    for malformed in [b"123".as_slice(), b"4g"] {
        let report = run_steps(
            malformed,
            vec![Operation::HexDecode {}, Operation::Reverse {}],
        )?;
        assert_eq!(report.status, DerivationStatus::Failed { step_index: 0 });
        assert_eq!(report.output, malformed);
        assert_eq!(report.output_sha256, l2_workbench::sha256(malformed));
        assert!(matches!(
            step_status(&report, 0),
            Some(StepStatus::Failed { .. })
        ));
        assert!(matches!(
            step_status(&report, 1),
            Some(StepStatus::Skipped { after_step: 0 })
        ));
    }
    Ok(())
}

#[test]
fn base64_encode_and_decode_alphabet_padding() -> TestResult {
    for (input, alphabet, padding, expected) in [
        (
            b"QQ==".as_slice(),
            Base64Alphabet::Standard,
            Base64Padding::Required,
            Some(b"A".as_slice()),
        ),
        (
            b"-_8",
            Base64Alphabet::UrlSafe,
            Base64Padding::Forbidden,
            Some([0xfb, 0xff].as_slice()),
        ),
        (
            b"-_8",
            Base64Alphabet::Standard,
            Base64Padding::Forbidden,
            None,
        ),
        (
            b"QQ",
            Base64Alphabet::Standard,
            Base64Padding::Required,
            None,
        ),
        (
            b"QQ==",
            Base64Alphabet::Standard,
            Base64Padding::Forbidden,
            None,
        ),
    ] {
        let report = run_step(input, base64_decode(alphabet, padding))?;
        if let Some(expected) = expected {
            assert_eq!(report.output, expected);
        } else {
            assert_eq!(report.status, DerivationStatus::Failed { step_index: 0 });
        }
    }

    for (alphabet, padding, expected) in [
        (
            Base64Alphabet::Standard,
            Base64Padding::Required,
            b"+/8=".as_slice(),
        ),
        (Base64Alphabet::UrlSafe, Base64Padding::Forbidden, b"-_8"),
    ] {
        let report = run_step(&[0xfb, 0xff], Operation::Base64Encode { alphabet, padding })?;
        assert_eq!(report.output, expected);
    }
    Ok(())
}
