use super::{RESIDENT, Ranges};

#[test]
fn corrupt_or_missing_origins_block_expansion() -> Result<(), Box<dyn std::error::Error>> {
    let mut ranges = Ranges::default();
    for input in 1..=u64::try_from(RESIDENT + 1)? {
        ranges.insert(7, input, &mut None)?;
    }
    let db = ranges.store.as_ref().ok_or("expected spilled inputs")?;
    db.execute("UPDATE inputs SET checksum=zeroblob(32) WHERE input=1", [])?;
    assert!(ranges.page(7, 0, 0).is_err());

    // The final cursor must fail even if the remaining rows validate
    db.execute("DELETE FROM inputs WHERE input=?1", [RESIDENT + 1])?;
    assert!(ranges.page(7, u64::try_from(RESIDENT)?, RESIDENT).is_err());
    Ok(())
}
