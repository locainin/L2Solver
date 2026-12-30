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
    let fields = RawObject::parse(raw, &scratch)?;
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
