use super::{TestResult, node};
use super::{canonical, decode_v, encode_case, replace};
use l2_workbench::evidence::{Case, MAX_NODE_DETAILS_BYTES};
use serde_json::{Value, json};

fn fixture(version: u32) -> TestResult<Vec<u8>> {
    let bytes: &[u8] = if version == 3 {
        include_bytes!("fixtures/published-v3.jsonl")
    } else {
        include_bytes!("fixtures/published-v4.jsonl")
    };
    replace(bytes, "header", "/value/version", json!(version))
}

#[cfg(target_pointer_width = "64")]
#[test]
fn only_paged_publication_accepts_aggregate_details_beyond_legacy_limits() -> TestResult {
    use l2_workbench::evidence::{MAX_TOTAL_DETAILS_BYTES, PublishedEvidenceLimits};

    // Repeated dictionary values minimize the wire size. The reader must count
    // each expanded occurrence even when its text is stored only once
    let mut case = Case::new();
    case.enable_paged_relationships();
    let details = json!({"text": "z".repeat(MAX_NODE_DETAILS_BYTES - 11)});
    for _ in 0..=MAX_TOTAL_DETAILS_BYTES / MAX_NODE_DETAILS_BYTES {
        node(&mut case, "receipt", details.clone())?;
    }
    assert!(case.resource_usage().details_bytes > MAX_TOTAL_DETAILS_BYTES);
    let encoded = super::assert_roundtrip(&case, &json!({"kind":"details"}), 1)?;
    let legacy = replace(&encoded, "header", "/value/version", json!(7))?;
    let limits = PublishedEvidenceLimits::new(64 << 20, 16 << 20);
    let error = super::decode_bytes(7, &legacy, limits)
        .err()
        .ok_or("legacy decoder accepted oversized details")?;
    assert!(
        error
            .to_string()
            .contains("Case details exceed their limit")
    );
    Ok(())
}

fn wrap_value(version: u32, value: &Value) -> Value {
    if version == 3 {
        json!({"kind":"value","value":value})
    } else {
        json!([1, value])
    }
}

fn dictionary_attack(version: u32, value: &str, refs: usize) -> TestResult<Vec<u8>> {
    let bytes = fixture(version)?;
    let header: Value = serde_json::from_slice(
        bytes
            .split(|b| *b == b'\n')
            .next()
            .ok_or("header missing")?,
    )?;
    let mut dict = header
        .pointer("/value/strings")
        .and_then(Value::as_array)
        .ok_or("dictionary is missing")?
        .clone();
    let idx = dict.len();
    dict.push(json!(value));
    let bytes = replace(&bytes, "header", "/value/strings", json!(dict))?;
    let details = if version == 3 {
        let mut f: Vec<Value> = (0..refs)
            .map(|n| json!([format!("key_{n}"), {"kind":"text","value":idx}]))
            .collect();
        f.push(json!(["sentinel", {"kind":"text","value":99999}]));
        json!({"kind":"object","value":f})
    } else {
        let mut f: Vec<Value> = (0..refs)
            .map(|n| json!([format!("key_{n}"), 0, idx]))
            .collect();
        f.push(json!(["sentinel", 0, 99999]));
        json!([0, f])
    };
    replace(&bytes, "node", "/value/4", details)
}

fn expect_early_detail_limit(version: u32, bytes: &[u8]) -> TestResult {
    let err = decode_v(version, bytes)
        .err()
        .ok_or("oversized details must be rejected")?;
    assert!(
        err.to_string().contains("node details exceed their limit"),
        "detail expansion must stop before the later invalid reference: {err}"
    );
    Ok(())
}

fn assert_raw_details_all_versions(raw: &str) -> TestResult {
    let mut case = Case::new();
    node(&mut case, "probe", serde_json::from_str(raw)?)?;
    let scope = json!({"kind":"detail_preflight"});
    let (_, expected) = canonical(&case, &scope, 1)?;
    let (_, base) = encode_case(&case, &scope, 1)?;
    let marker = "detail_preflight_raw_value_marker";
    for version in 3..=6 {
        let bytes = replace(&base, "header", "/value/version", json!(version))?;
        let bytes = replace(
            &bytes,
            "node",
            "/value/4",
            wrap_value(version, &json!(marker)),
        )?;
        let wire = String::from_utf8(bytes)?.replace(&format!("\"{marker}\""), raw);
        assert_eq!(decode_v(version, wire.as_bytes())?, expected);
    }
    Ok(())
}

#[test]
fn oversized_dictionary_raw_and_digest_details_stop_before_later_references() -> TestResult {
    let huge = "x".repeat(MAX_NODE_DETAILS_BYTES + 1);
    let chunk = "x".repeat(1000);
    for version in 3..=6 {
        for (value, refs) in [(huge.as_str(), 1), (chunk.as_str(), 5)] {
            expect_early_detail_limit(version, &dictionary_attack(version, value, refs)?)?;
        }
        let obj = if version == 3 {
            json!({"kind":"object","value":[
                ["first", {"kind":"value","value":huge}],
                ["sentinel", {"kind":"text","value":99999}]
            ]})
        } else {
            json!([0, [["first", 1, huge], ["sentinel", 0, 99999]]])
        };
        let base = fixture(version)?;
        for details in [obj, wrap_value(version, &json!([huge]))] {
            expect_early_detail_limit(version, &replace(&base, "node", "/value/4", details)?)?;
        }
    }
    let mut fields: Vec<Value> = (0..70)
        .map(|n| json!([format!("key_{n}"), 2, null]))
        .collect();
    fields.push(json!(["sentinel", 0, 99999]));
    for version in 5..=6 {
        let forged = replace(&fixture(version)?, "node", "/value/4", json!([0, fields]))?;
        expect_early_detail_limit(version, &forged)?;
    }
    Ok(())
}

#[test]
fn raw_and_object_details_preserve_canonical_values_escapes_exact_limits_and_depth() -> TestResult {
    let canonical_raw = format!(
        r#" {{ "nested":{{"value":"{}", "value":"kept"}}, "escape":"a\u000ab", "emoji":"\ud83d\udca1", "negative_zero":-0.0, "number":1e0, "large":18446744073709551616, "small":1e-6 }} "#,
        "x".repeat(8_000)
    );
    let escaped_raw = format!("\"{}\"", r"\u0061".repeat(1_000));
    assert!(escaped_raw.len() > MAX_NODE_DETAILS_BYTES);
    let prefix = "quote\" slash\\ newline\n light💡";
    let pad = MAX_NODE_DETAILS_BYTES - serde_json::to_vec(&json!({"text":prefix}))?.len();
    let exact_raw = serde_json::to_string(&json!({"text":format!("{prefix}{}", "x".repeat(pad))}))?;
    assert_eq!(exact_raw.len(), MAX_NODE_DETAILS_BYTES);
    let nested_raw = format!("{}0{}", "[".repeat(120), "]".repeat(120));
    for raw in [canonical_raw, escaped_raw, exact_raw, nested_raw] {
        assert_raw_details_all_versions(&raw)?;
    }

    let obj_pad = MAX_NODE_DETAILS_BYTES
        - serde_json::to_vec(&json!({"value":prefix,"z":false,"index":7}))?.len();
    let text = format!("{prefix}{}", "x".repeat(obj_pad));
    let details = json!({"value":text,"z":false,"index":7});
    assert_eq!(serde_json::to_vec(&details)?.len(), MAX_NODE_DETAILS_BYTES);
    let mut case = Case::new();
    node(&mut case, "probe", details)?;
    let scope = json!({"kind":"detail_preflight"});
    let (_, expected) = canonical(&case, &scope, 1)?;
    let (_, bytes) = encode_case(&case, &scope, 1)?;
    for version in 3..=6 {
        let mut wire = replace(&bytes, "header", "/value/version", json!(version))?;
        if version == 3 {
            wire = replace(
                &wire,
                "node",
                "/value/4",
                json!({"kind":"object","value":[
                    ["value", {"kind":"text","value":text}],
                    ["z", {"kind":"value","value":false}],
                    ["index", {"kind":"value","value":7}]
                ]}),
            )?;
        }
        assert_eq!(decode_v(version, &wire)?, expected);
    }
    Ok(())
}
