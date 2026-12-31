use super::support::{TestResult, ZERO_AES_GCM_CT_TAG, recipe, run_step, step_status};
use l2_workbench::derivation::{
    AesGcmTagLayout, CounterByteOrder, CounterWidth, DerivationError, DerivationLimits,
    DerivationStatus, Operation, SecretBytes, SeedCounterOrder, StepFailure, StepStatus,
    run_with_limits,
};
use serde_json::json;
use std::error::Error;

fn sha256_op(
    seed: &[u8],
    initial_counter: u64,
    counter_width: CounterWidth,
    counter_byte_order: CounterByteOrder,
    seed_order: SeedCounterOrder,
) -> Operation {
    Operation::Sha256CounterXor {
        seed: SecretBytes::new(seed.to_vec()).into(),
        initial_counter,
        counter_width,
        counter_byte_order,
        seed_order,
    }
}

fn aes_gcm_op(key: Vec<u8>, aad: &[u8], tag_layout: AesGcmTagLayout) -> Operation {
    Operation::AesGcmDecrypt {
        key: SecretBytes::new(key).into(),
        nonce: vec![0; 12].into(),
        associated_data: aad.to_vec().into(),
        tag_layout,
    }
}

fn scrypt_op(salt: &[u8], log_n: u8, r: u32, p: u32, output_length: usize) -> Operation {
    Operation::ScryptDerive {
        salt: SecretBytes::new(salt.to_vec()).into(),
        log_n,
        r,
        p,
        output_length,
    }
}

fn decode_hex(value: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("hex fixture has odd length".into());
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

#[test]
fn sha256_counter_width_endian_vectors() -> TestResult {
    let input: Vec<u8> = (0_u8..33).collect();
    for (width, order, seed_order, initial, expected_hex) in [
        (
            CounterWidth::OneByte,
            CounterByteOrder::BigEndian,
            SeedCounterOrder::SeedThenCounter,
            9,
            "8db5dd78220dd4087ccebed9cae6ef1b65bf2fb5f24d45bcc8ed29499af957a0cd",
        ),
        (
            CounterWidth::TwoBytes,
            CounterByteOrder::LittleEndian,
            SeedCounterOrder::CounterThenSeed,
            0x1234,
            "c2b76aadff2872dba7e70f69becdace073e83911bafae0560f080013c92df1362a",
        ),
        (
            CounterWidth::FourBytes,
            CounterByteOrder::BigEndian,
            SeedCounterOrder::SeedThenCounter,
            0x0102_0304,
            "de7571252c8329b1765c729d7fe542585f4f8c7c47d2b864c4a3d74b592eb75805",
        ),
        (
            CounterWidth::EightBytes,
            CounterByteOrder::LittleEndian,
            SeedCounterOrder::CounterThenSeed,
            0x0102_0304_0506_0708,
            "a95e996462a2868c6fc86e130509fb1132473566e1256a8b2a2e3fee27874ed529",
        ),
    ] {
        let report = run_step(&input, sha256_op(b"abc", initial, width, order, seed_order))?;
        assert_eq!(report.output, decode_hex(expected_hex)?);
        assert_eq!(report.status, DerivationStatus::Completed);
    }
    Ok(())
}

#[test]
fn sha256_counter_without_replacing_input() -> TestResult {
    let base = |initial| {
        sha256_op(
            b"seed",
            initial,
            CounterWidth::OneByte,
            CounterByteOrder::BigEndian,
            SeedCounterOrder::SeedThenCounter,
        )
    };
    let out_of_range = run_step(b"prior bytes", base(256))?;
    assert_eq!(out_of_range.output, b"prior bytes");
    assert_eq!(
        out_of_range.status,
        DerivationStatus::Failed { step_index: 0 }
    );
    assert!(matches!(
        step_status(&out_of_range, 0),
        Some(StepStatus::Failed {
            error: StepFailure::CounterValueOutOfRange { .. }
        })
    ));

    let exhausted = run_step(&[7_u8; 33], base(255))?;
    assert_eq!(exhausted.output, [7_u8; 33]);
    assert_eq!(exhausted.status, DerivationStatus::Failed { step_index: 0 });
    assert!(matches!(
        step_status(&exhausted, 0),
        Some(StepStatus::Failed {
            error: StepFailure::CounterExhausted
        })
    ));

    let final_usable = run_step(&[7_u8; 32], base(255))?;
    assert_eq!(final_usable.output.len(), 32);
    assert_eq!(final_usable.status, DerivationStatus::Completed);
    Ok(())
}

#[test]
fn aes_gcm_detached_tag_offset() -> TestResult {
    let aes_256 = decode_hex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")?;
    let mut detached = ZERO_AES_GCM_CT_TAG
        .get(16..)
        .ok_or("AES-128 fixture has no tag")?
        .to_vec();
    detached.extend_from_slice(
        ZERO_AES_GCM_CT_TAG
            .get(..16)
            .ok_or("AES-128 fixture has no ciphertext")?,
    );
    for (input, key_len, layout) in [
        (
            ZERO_AES_GCM_CT_TAG.as_slice(),
            16,
            AesGcmTagLayout::Appended,
        ),
        (aes_256.as_slice(), 32, AesGcmTagLayout::Appended),
        (
            detached.as_slice(),
            16,
            AesGcmTagLayout::Detached { tag_offset: 0 },
        ),
    ] {
        let report = run_step(input, aes_gcm_op(vec![0; key_len], &[], layout))?;
        assert_eq!(report.output, [0_u8; 16]);
        assert_eq!(report.status, DerivationStatus::Completed);
    }
    Ok(())
}

#[test]
fn aes_gcm_parameters_and_authentication_failures() -> TestResult {
    let mut bad_tag = ZERO_AES_GCM_CT_TAG;
    *bad_tag.last_mut().ok_or("AES-GCM fixture is empty")? ^= 1;
    let cases = [
        (
            b"unchanged input".as_slice(),
            aes_gcm_op(vec![0; 24], &[], AesGcmTagLayout::Appended),
            StepFailure::InvalidAesGcmParameters,
        ),
        (
            b"too short".as_slice(),
            aes_gcm_op(vec![0; 16], &[], AesGcmTagLayout::Appended),
            StepFailure::InvalidAesGcmLayout,
        ),
        (
            &[0_u8; 32],
            aes_gcm_op(
                vec![0; 16],
                &[],
                AesGcmTagLayout::Detached {
                    tag_offset: usize::MAX,
                },
            ),
            StepFailure::InvalidAesGcmLayout,
        ),
        (
            bad_tag.as_slice(),
            aes_gcm_op(vec![0; 16], &[], AesGcmTagLayout::Appended),
            StepFailure::AuthenticatedDecryptionFailed,
        ),
        (
            ZERO_AES_GCM_CT_TAG.as_slice(),
            aes_gcm_op(
                vec![0; 16],
                b"caller supplied AAD",
                AesGcmTagLayout::Appended,
            ),
            StepFailure::AuthenticatedDecryptionFailed,
        ),
    ];
    for (input, op, expected_err) in cases {
        let report = run_step(input, op)?;
        assert_eq!(report.output, input);
        assert_eq!(report.status, DerivationStatus::Failed { step_index: 0 });
        assert_eq!(
            step_status(&report, 0),
            Some(&StepStatus::Failed {
                error: expected_err
            })
        );
    }
    Ok(())
}

#[test]
fn scrypt_derivation_vectors_and_invalid_parameters() -> TestResult {
    let report = run_step(b"", scrypt_op(&[], 4, 1, 1, 64))?;
    assert_eq!(
        report.output,
        decode_hex(
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        )?
    );
    assert_eq!(report.status, DerivationStatus::Completed);
    assert_eq!(report.work_bytes, 2368);
    assert!(matches!(step_status(&report, 0), Some(StepStatus::Applied)));

    for op in [
        scrypt_op(&[], 4, 0, 1, 32),
        scrypt_op(&[], 4, 1, 0, 32),
        scrypt_op(&[], 4, 1, 1, 0),
    ] {
        let report = run_step(b"prior password bytes", op)?;
        assert_eq!(report.output, b"prior password bytes");
        assert_eq!(report.status, DerivationStatus::Failed { step_index: 0 });
        assert!(matches!(
            step_status(&report, 0),
            Some(StepStatus::Failed {
                error: StepFailure::InvalidScryptParameters
            })
        ));
    }
    Ok(())
}

#[test]
fn scrypt_derivation_work_output_and_parameter_budgets() -> TestResult {
    let scrypt_recipe = recipe(vec![scrypt_op(&[], 4, 1, 1, 64)]);
    let estimated_work = (128 * 16) + (128 * 2);

    let work_limited = run_with_limits(
        b"",
        &scrypt_recipe,
        DerivationLimits {
            max_work_bytes: estimated_work - 1,
            ..DerivationLimits::default()
        },
    )?;
    assert_eq!(work_limited.output, b"");
    assert!(matches!(
        step_status(&work_limited, 0),
        Some(StepStatus::Failed {
            error: StepFailure::WorkBudgetExceeded { .. }
        })
    ));

    let exact = run_with_limits(
        b"",
        &scrypt_recipe,
        DerivationLimits {
            max_work_bytes: estimated_work + 64,
            ..DerivationLimits::default()
        },
    )?;
    assert_eq!(exact.status, DerivationStatus::Completed);
    assert_eq!(exact.work_bytes, estimated_work + 64);

    let output_limited = run_with_limits(
        b"",
        &scrypt_recipe,
        DerivationLimits {
            max_output_bytes: 63,
            ..DerivationLimits::default()
        },
    )?;
    assert_eq!(output_limited.output, b"");
    assert!(matches!(
        step_status(&output_limited, 0),
        Some(StepStatus::Failed {
            error: StepFailure::OutputLimitExceeded { limit: 63 }
        })
    ));

    let unrepresentable = run_step(b"", scrypt_op(&[], u8::MAX, 1, 1, 32))?;
    assert_eq!(unrepresentable.output, b"");
    assert!(matches!(
        step_status(&unrepresentable, 0),
        Some(StepStatus::Failed {
            error: StepFailure::WorkBudgetExceeded { .. }
        })
    ));

    let salt_limit = b"explicit salt".len() - 1;
    assert_eq!(
        run_with_limits(
            b"password",
            &recipe(vec![scrypt_op(b"explicit salt", 4, 1, 1, 16)]),
            DerivationLimits {
                max_recipe_parameter_bytes: salt_limit,
                ..DerivationLimits::default()
            },
        ),
        Err(DerivationError::RecipeParametersTooLarge { limit: salt_limit })
    );
    Ok(())
}

#[test]
fn crypto_material_budget_redacted_receipts() -> TestResult {
    let seed = b"secret seed".to_vec();
    let key = vec![0xa5; 16];
    let cases = [
        (
            recipe(vec![aes_gcm_op(
                key.clone(),
                &[1, 2, 3],
                AesGcmTagLayout::Appended,
            )]),
            "key",
            key,
            30,
        ),
        (
            recipe(vec![sha256_op(
                &seed,
                0,
                CounterWidth::FourBytes,
                CounterByteOrder::BigEndian,
                SeedCounterOrder::SeedThenCounter,
            )]),
            "seed",
            seed.clone(),
            seed.len() - 1,
        ),
    ];
    for (rec, field, secret, limit) in cases {
        let serialized = serde_json::to_value(&rec)?;
        assert_eq!(
            serialized.pointer(&format!("/steps/0/{field}/byte_length")),
            Some(&json!(secret.len()))
        );
        assert_eq!(
            serialized.pointer(&format!("/steps/0/{field}/sha256")),
            Some(&json!(l2_workbench::sha256(&secret)))
        );
        assert!(!format!("{:?}", rec.steps).contains(&format!("{secret:?}")));
        assert_eq!(
            run_with_limits(
                b"",
                &rec,
                DerivationLimits {
                    max_recipe_parameter_bytes: limit,
                    ..DerivationLimits::default()
                },
            ),
            Err(DerivationError::RecipeParametersTooLarge { limit })
        );
    }
    Ok(())
}

#[test]
fn crypto_operations_intermediate_work_budgets() -> TestResult {
    let op = sha256_op(
        b"seed",
        1,
        CounterWidth::OneByte,
        CounterByteOrder::BigEndian,
        SeedCounterOrder::SeedThenCounter,
    );
    let rec = recipe(vec![op.clone()]);
    let input = [3_u8; 33];

    for (limits, expected_err) in [
        (
            DerivationLimits {
                max_output_bytes: 32,
                ..DerivationLimits::default()
            },
            StepFailure::OutputLimitExceeded { limit: 32 },
        ),
        (
            DerivationLimits {
                max_work_bytes: 75,
                ..DerivationLimits::default()
            },
            StepFailure::WorkBudgetExceeded { limit: 75 },
        ),
    ] {
        let report = run_with_limits(&input, &rec, limits)?;
        assert_eq!(report.output, input);
        assert_eq!(
            step_status(&report, 0),
            Some(&StepStatus::Failed {
                error: expected_err
            })
        );
    }

    let intermediate_input = [3_u8; 32];
    let inter = run_with_limits(
        &intermediate_input,
        &recipe(vec![Operation::Reverse {}, op]),
        DerivationLimits {
            max_output_bytes: 64,
            max_intermediate_bytes: 32,
            ..DerivationLimits::default()
        },
    )?;
    assert_eq!(inter.output, intermediate_input);
    assert_eq!(inter.intermediate_bytes, intermediate_input.len());
    assert_eq!(inter.status, DerivationStatus::Failed { step_index: 1 });
    assert_eq!(
        step_status(&inter, 1),
        Some(&StepStatus::Failed {
            error: StepFailure::OutputLimitExceeded { limit: 0 }
        })
    );

    let exact = run_with_limits(
        &input,
        &rec,
        DerivationLimits {
            max_work_bytes: 76,
            ..DerivationLimits::default()
        },
    )?;
    assert_eq!(exact.output.len(), input.len());
    assert_eq!(exact.work_bytes, 76);
    assert_eq!(exact.status, DerivationStatus::Completed);
    Ok(())
}

#[test]
fn preview_matches_full_step_budgets() -> TestResult {
    let rec = recipe(vec![Operation::Reverse {}, Operation::Reverse {}]);
    for max_work_bytes in [3, 7, 8, 15, 16] {
        let limits = DerivationLimits {
            max_work_bytes,
            ..DerivationLimits::default()
        };
        let report = run_with_limits(b"abcd", &rec, limits)?;
        let preview = l2_workbench::derivation::preview_with_limits(b"abcd", &rec, limits)?;
        assert_eq!(preview.status, report.status);
        assert_eq!(preview.work_bytes, report.work_bytes);
        assert_eq!(preview.resource_limited, max_work_bytes < 16);
        if !preview.resource_limited {
            assert_eq!(preview.output, report.output);
        }
    }
    Ok(())
}

#[test]
fn invalid_preview_input_is_not_a_resource_limit() -> TestResult {
    let rec = recipe(vec![Operation::HexDecode {}]);
    let limits = DerivationLimits::default();
    let report = run_with_limits(b"zz", &rec, limits)?;
    let preview = l2_workbench::derivation::preview_with_limits(b"zz", &rec, limits)?;
    assert_eq!(preview.status, report.status);
    assert_eq!(preview.work_bytes, report.work_bytes);
    assert!(!preview.resource_limited);
    assert!(preview.output.is_empty());
    Ok(())
}
