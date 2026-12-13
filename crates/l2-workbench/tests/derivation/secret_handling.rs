use super::support::{TestResult, constrained, recipe};
use l2_workbench::{
    derivation::{Constraint, Operation, Recipe, SecretBytes, run},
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
fn scrypt_password_identity_used_receipts() -> TestResult {
    let password = b"private password";
    let salt = b"private salt".to_vec();
    let salt_hash = l2_workbench::sha256(&salt);
    let rec = recipe(vec![Operation::ScryptDerive {
        salt: SecretBytes::new(salt.clone()).into(),
        log_n: 4,
        r: 1,
        p: 1,
        output_length: 32,
    }]);

    let serialized_rec = serde_json::to_value(&rec)?;
    assert_eq!(
        serialized_rec.pointer("/steps/0/salt/byte_length"),
        Some(&json!(salt.len()))
    );
    assert_eq!(
        serialized_rec.pointer("/steps/0/salt/sha256"),
        Some(&json!(salt_hash))
    );
    assert!(!serialized_rec.to_string().contains("private salt"));
    assert!(!format!("{rec:?}").contains("private salt"));

    let report = run(password, &rec)?;
    let report_json = serde_json::to_value(&report)?;
    assert_eq!(
        report_json.pointer("/steps/0/operation/salt/sha256"),
        Some(&json!(salt_hash))
    );
    for secret in ["private password", "private salt"] {
        assert!(!report_json.to_string().contains(secret));
        assert!(!format!("{report:?}").contains(secret));
    }
    Ok(())
}
