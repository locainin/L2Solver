use super::support::TestResult;
use l2_workbench::{
    derivation::{normalization_work_bound, normalize_message_with_memory},
    job::{MemoryBudget, MemoryClass},
};
use std::error::Error;

fn normalize(input: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let budget = MemoryBudget::new(1024 * 1024);
    let mut lease = budget.try_reserve(MemoryClass::Executor, 0)?;
    Ok(normalize_message_with_memory(input, &mut lease)?)
}

#[test]
fn normalizes_entities_and_bounds_work() -> TestResult {
    assert_eq!(
        normalize(b"A\r\n&amp; &lt; &gt; &quot; &apos; &#65; &#x42; &#x1F642;")?,
        "A\n& < > \" ' A B 🙂".as_bytes()
    );
    let malformed = b"&unknown; &#x; &#-3; &amp &#12345678901234567890;";
    assert_eq!(normalize(malformed)?, malformed);

    let mixed = b"&a\rmp; &#0; &#xD800; &#x80;";
    let output = normalize(mixed)?;
    assert_eq!(output, "& \u{fffd} \u{fffd} €".as_bytes());
    assert!(output.len() <= mixed.len());
    assert_eq!(normalization_work_bound(100), Some(800));
    assert_eq!(normalization_work_bound(usize::MAX), None);
    Ok(())
}
