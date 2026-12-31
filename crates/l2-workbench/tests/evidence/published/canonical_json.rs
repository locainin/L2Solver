use super::{CanonicalJson, RawObject, Scratch, parser_workspace};
use crate::job::MemoryBudget;
use serde_json::value::RawValue;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn receipt_reuses_small_reservations_until_parser_returns() -> TestResult {
    let budget = MemoryBudget::new(8192);
    let scratch = Scratch::new(Some(&budget))?;
    // A publication can have persistent dictionary storage before a receipt
    scratch.grow(32)?;
    let workspace = parser_workspace(b"[]", &scratch)?;
    let mut entry = scratch.claim_field(256)?;
    entry.grow(128)?;
    let peak = budget.snapshot()?.used_bytes;
    drop(entry);
    assert_eq!(budget.snapshot()?.used_bytes, peak);
    let next = scratch.claim_field(384)?;
    assert_eq!(budget.snapshot()?.used_bytes, peak);
    assert!(scratch.claim(8193 - peak).is_err());
    drop(next);
    drop(workspace);
    assert_eq!(budget.snapshot()?.used_bytes, 32);
    drop(scratch);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn receipt_borrows_plain_keys_and_decodes_escaped_duplicates() -> TestResult {
    let raw: &RawValue = serde_json::from_str(r#"{"z":false,"a":0,"\u0061":42,"abc":"ok"}"#)?;
    let scratch = Scratch::new(None)?;
    let fields = RawObject::parse(super::Json::parse(raw.get().as_bytes())?, &scratch)?;
    let (key, _) = fields.unique().nth(1).ok_or("missing key")?;
    let original = raw.get();
    let start = original.find("abc").ok_or("missing literal")?;
    assert_eq!(
        key.as_ptr(),
        original.get(start..).ok_or("missing literal")?.as_ptr()
    );
    assert_eq!(
        serde_json::to_string(&CanonicalJson {
            bytes: original.as_bytes(),
            scratch: &scratch
        })?,
        r#"{"a":42,"abc":"ok","z":false}"#
    );
    Ok(())
}

#[test]
fn large_field_releases_capacity_immediately() -> TestResult {
    let budget = MemoryBudget::new(256 * 1024);
    let scratch = Scratch::new(Some(&budget))?;
    let _workspace = parser_workspace(b"[]", &scratch)?;
    let initial = budget.snapshot()?.used_bytes;
    drop(scratch.claim_field(128 * 1024)?);
    assert_eq!(budget.snapshot()?.used_bytes, initial);
    Ok(())
}

#[test]
fn receipt_preserves_numeric_and_string_encoding() -> TestResult {
    let scratch = Scratch::new(None)?;
    let input = br#"[null,false,true,"","abc","\n\t",0,-0,-123,1.0,4e8,18446744073709551615,18446744073709551616]"#;
    let canonical = serde_json::to_vec(&CanonicalJson {
        bytes: input,
        scratch: &scratch,
    })?;
    assert_eq!(
        canonical,
        serde_json::to_vec(&serde_json::from_slice::<serde_json::Value>(input)?)?
    );
    for invalid in [
        r#""\ud800""#,
        r#""\x""#,
        "0xA",
        "00",
        "[23.]",
        "01",
        "truefalse",
    ] {
        assert!(
            serde_json::to_vec(&CanonicalJson {
                bytes: invalid.as_bytes(),
                scratch: &scratch
            })
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn nested_fields_keep_json_boundaries_and_last_duplicate() -> TestResult {
    let scratch = Scratch::new(None)?;
    let row = r#" { "ü" : [ -7, 3e-4, null, [true, false], { "": [] } ],
        "a":[ "},][", "\\", "\"\\", "λ", "\uD834\uDD1E" ],
        "\u00fc": [ {"内": "a\tb"}, {}, 42 ] } "#;
    let input = format!("[{}]", vec![row; 128].join(",\r\n"));
    let actual = serde_json::to_vec(&CanonicalJson {
        bytes: input.as_bytes(),
        scratch: &scratch,
    })?;
    assert_eq!(
        actual,
        serde_json::to_vec(&serde_json::from_str::<serde_json::Value>(&input)?)?
    );
    for invalid in [
        r#"{"a":[] "b":0}"#,
        "[1,]",
        "[[}]",
        r#"[{"a":"\ud800"}]"#,
        "[true]{}",
    ] {
        assert!(
            serde_json::to_vec(&CanonicalJson {
                bytes: invalid.as_bytes(),
                scratch: &scratch
            })
            .is_err()
        );
    }
    Ok(())
}

proptest::proptest! {
    #[test]
    fn receipt_strings_match_serde(
        fields in proptest::collection::vec((".{0,32}", ".{0,48}"), 0..16),
    ) {
        let entries = fields.into_iter().enumerate().map(|(index, (key, text))| {
            (key, serde_json::json!([index, {"text": text}, [], false]))
        });
        let reference = serde_json::Value::Object(entries.collect());
        let bytes = serde_json::to_vec_pretty(&reference)?;
        let scratch = Scratch::new(None)?;
        let encoded = serde_json::to_vec(&CanonicalJson { bytes: &bytes, scratch: &scratch })?;
        proptest::prop_assert_eq!(encoded, serde_json::to_vec(&reference)?);
        let arena_encoded = crate::evidence::canonicalize_json(&bytes)?;
        proptest::prop_assert_eq!(arena_encoded, serde_json::to_vec(&reference)?);
    }
}

#[test]
fn arena_canonicalize_matches_serde_and_rejects_invalid() -> TestResult {
    let input = br#"{"z":1,"a":-0,"m":"\u0061\n\"\\","nested":{"start":1,"end":2},"a":2}"#;
    let actual = crate::evidence::canonicalize_json(input)?;
    let expected = serde_json::to_vec(&serde_json::from_slice::<serde_json::Value>(input)?)?;
    assert_eq!(actual, expected);
    for invalid in [
        br#""\ud800""#.as_slice(),
        br#"{"a":1,}"#,
        br#""unterminated"#,
        b"\"ctrl\x01char\"",
        b"[1] trailing",
    ] {
        assert!(crate::evidence::canonicalize_json(invalid).is_err());
    }
    Ok(())
}

#[test]
fn wide_arrays_require_more_than_depth_workspace() -> TestResult {
    let budget = MemoryBudget::new(8192);
    let scratch = Scratch::new(Some(&budget))?;
    let input = format!("[{}0]", "0,".repeat(4096));
    let value = CanonicalJson {
        bytes: input.as_bytes(),
        scratch: &scratch,
    };
    assert!(serde_json::to_vec(&value).is_err());
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}

#[test]
fn reused_array_storage_stays_charged_until_drop() -> TestResult {
    let budget = MemoryBudget::new(128 * 1024);
    let scratch = Scratch::new(Some(&budget))?;
    let mut arena = super::super::arena_json::JsonArena::new(&scratch);
    let input = format!("[{}0]", "0,".repeat(1023));
    arena.parse(input.as_bytes(), &scratch)?;
    let retained = budget.snapshot()?.used_bytes;
    assert!(retained >= 1024 * 8);
    arena.parse(b"[1,2]", &scratch)?;
    assert_eq!(budget.snapshot()?.used_bytes, retained);
    drop(arena);
    assert_eq!(budget.snapshot()?.used_bytes, 0);
    Ok(())
}
