use super::support::{TestResult, constrained, recipe};
use l2_workbench::{
    derivation::{
        Constraint, DerivationLimits, DerivationStatus, Operation, Recipe, SecretBytes, run,
        run_with_selected_input,
    },
    evidence::Case,
    validation::Validator,
};
use serde_json::json;

#[test]
fn authenticated_decryption_key_identity_retained() -> TestResult {
    let key = vec![0xa5; 16];
    let key_hash = l2_workbench::sha256(&key);
    let key_debug = format!("{key:?}");
    let rec = constrained(
        Vec::new(),
        vec![Constraint::AesGcm {
            key: key.clone().into(),
            nonce: vec![0; 12].into(),
            associated_data: Vec::new().into(),
        }],
    );

    let serialized = serde_json::to_value(&rec)?;
    assert_eq!(
        serialized.pointer("/constraints/0/key/byte_length"),
        Some(&json!(16))
    );
    assert_eq!(
        serialized.pointer("/constraints/0/key/sha256"),
        Some(&json!(key_hash))
    );
    assert!(!format!("{rec:?}").contains(&key_debug));

    let decoded: Recipe = serde_json::from_value(json!({
        "steps": [],
        "constraints": [{"kind": "aes_gcm", "key": key, "nonce": vec![0; 12], "associated_data": []}]
    }))?;
    assert_eq!(decoded, rec);

    let report = run(b"not authenticated data", &rec)?;
    assert_eq!(
        serde_json::to_value(&report)?.pointer("/constraints/0/constraint/key/sha256"),
        Some(&json!(key_hash))
    );
    assert!(!format!("{report:?}").contains(&key_debug));

    let validator = Validator::AesGcm {
        key: &key,
        nonce: &[0; 12],
        associated_data: &[],
    };
    assert!(!format!("{validator:?}").contains(&key_debug));
    Ok(())
}

#[test]
fn scrypt_receipt_identifies_retained_input() -> TestResult {
    const INPUT: &str = "private password";
    const SALT: &str = "private salt";
    let mut case = Case::new();
    let input = case.add_bytes_node("candidate", INPUT.as_bytes(), Vec::new(), json!({}))?;
    let salt_hash = l2_workbench::sha256(SALT.as_bytes());
    let rec = recipe(vec![Operation::ScryptDerive {
        salt: SecretBytes::new(SALT.as_bytes().to_vec()).into(),
        log_n: 4,
        r: 1,
        p: 1,
        output_length: 32,
    }]);

    let serialized_rec = serde_json::to_value(&rec)?;
    assert_eq!(
        serialized_rec.pointer("/steps/0/salt/byte_length"),
        Some(&json!(SALT.len()))
    );
    assert_eq!(
        serialized_rec.pointer("/steps/0/salt/sha256"),
        Some(&json!(salt_hash))
    );
    assert!(!serialized_rec.to_string().contains(SALT));
    assert!(!format!("{rec:?}").contains(SALT));

    let report = run_with_selected_input(input, &rec, &case, DerivationLimits::default())?;
    assert_eq!(report.status, DerivationStatus::Completed);
    // The receipt identifies the blob that existed before the scrypt step
    let blob = case
        .node(input)
        .and_then(|node| node.blob.as_deref())
        .ok_or("missing input blob")?;
    assert_eq!(blob, format!("sha256:{}", report.input_sha256));
    let report_json = serde_json::to_value(&report)?;
    assert_eq!(
        report_json.pointer("/steps/0/input_sha256"),
        Some(&json!(report.input_sha256))
    );
    assert_eq!(
        report_json.pointer("/steps/0/operation/salt/sha256"),
        Some(&json!(salt_hash))
    );
    // Raw byte vectors appear as numeric arrays in both JSON and debug output
    let encoded = report_json.to_string();
    let debug = format!("{report:?}");
    for secret in [INPUT, SALT] {
        assert!(!encoded.contains(secret));
        assert!(!debug.contains(secret));
        assert!(!encoded.contains(&serde_json::to_string(secret.as_bytes())?));
        assert!(!debug.contains(&format!("{:?}", secret.as_bytes())));
    }
    Ok(())
}
