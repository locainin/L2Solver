use super::{Index, RESIDENT_ROWS};
use std::error::Error;

fn spilled() -> Result<(Index<u64>, u64), Box<dyn Error>> {
    let mut index = Index::default();
    let last = u64::try_from(RESIDENT_ROWS)? + 1;
    for id in 1..=last {
        index.insert(id, id)?;
    }
    Ok((index, last))
}

#[cfg(unix)]
#[test]
fn scratch_is_owner_only() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let (index, _) = spilled()?;
    let spill = index.spill.as_ref().ok_or("missing spill")?;
    let path = std::path::Path::new(spill.db.path().ok_or("missing database path")?);
    let permissions = path
        .parent()
        .ok_or("missing directory")?
        .metadata()?
        .permissions();
    assert_eq!(permissions.mode() & 0o077, 0);
    Ok(())
}

#[test]
fn duplicate_keys_cannot_cross_the_storage_boundary() -> Result<(), Box<dyn Error>> {
    let (mut index, last) = spilled()?;
    assert!(index.insert(1, last).is_err());
    assert_eq!(index.remove(1)?, Some(1));
    assert!(index.insert(last, 1).is_err());
    assert_eq!(index.remove(last)?, Some(last));
    Ok(())
}

#[test]
fn changed_projection_survives_until_final_check() -> Result<(), Box<dyn Error>> {
    let (mut index, last) = spilled()?;
    assert!(index.update(last, |value| {
        *value += 1;
        Ok(())
    })?);
    assert!(index.matches(last, |v| *v == last + 1)?);
    let mut total = 0;
    index.finish(|value| {
        total += value;
        Ok(())
    })?;
    assert_eq!(total, last * (last + 1) / 2 + 1);
    Ok(())
}

#[test]
fn damaged_or_lost_projections_fail_verification() -> Result<(), Box<dyn Error>> {
    for sql in ["UPDATE entries SET body=x'31'", "DELETE FROM entries"] {
        let (index, _) = spilled()?;
        index
            .spill
            .as_ref()
            .ok_or("missing spill")?
            .db
            .execute(sql, [])?;
        assert!(index.finish(|_| Ok(())).is_err());
    }
    Ok(())
}
