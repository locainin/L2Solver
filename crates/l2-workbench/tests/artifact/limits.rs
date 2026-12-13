use l2_workbench::artifact::{self, ArtifactError, MAX_REFERENCES};
use std::error::Error;

use super::support::{minimal_pe, put_u32};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn pe_import_descriptor_exact_quota_and_text_budget() -> TestResult {
    let section = 0x98 + 224;

    let mut quota = minimal_pe()?;
    quota.resize(0x10_300, 0);
    put_u32(&mut quota, section + 16, 0x10_100)?;
    put_u32(&mut quota, 0x98 + 96 + 12, 60)?;
    for idx in 0..MAX_REFERENCES {
        put_u32(&mut quota, 0x2b0 + idx * 4, 0x10c0)?;
    }
    put_u32(&mut quota, 0x254 + 12, 0x1080)?;
    let empty_thunk_rva = u32::try_from(MAX_REFERENCES)?
        .checked_mul(4)
        .and_then(|d| 0x10b0_u32.checked_add(d))
        .ok_or("thunk RVA overflow")?;
    put_u32(&mut quota, 0x254 + 16, empty_thunk_rva)?;
    assert_eq!(artifact::inspect(&quota)?.references.len(), MAX_REFERENCES);

    let mut long = minimal_pe()?;
    long.resize(0x3_000, 0);
    for (offset, value) in [
        (section + 16, 0x2_e00),
        (0x240, 0x1300),
        (0x24c, 0x1600),
        (0x250, 0x1300),
    ] {
        put_u32(&mut long, offset, value)?;
    }
    let mut name = vec![b'N'; 4_095];
    name.push(0);
    for start in [0x800, 0x1802] {
        long.get_mut(start..start + name.len())
            .ok_or("fixture name range outside image")?
            .copy_from_slice(&name);
    }
    for idx in 0..129_usize {
        put_u32(&mut long, 0x500 + idx * 4, 0x2600)?;
    }
    let result = artifact::inspect(&long);
    assert!(
        matches!(
            &result,
            Err(ArtifactError::LimitExceeded {
                field: "artifact reference text",
                maximum: 1_048_576,
            })
        ),
        "unexpected result: {result:?}"
    );
    Ok(())
}
