use super::{CapturePaths, EXTENDED, WIRED, run};
use std::{error::Error, fs};

#[test]
fn counts_each_input_reference() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let size = fs::metadata(files.path("lldp.pcap"))?.len();
    let second = WIRED.replace("wired.json", "second.json");
    let plan = |total| {
        format!(
            "version = 1\nlimits.max_total_input_bytes = {total}\n{WIRED}limits.max_input_bytes = {size}\n{second}"
        )
    };
    run(&files, &plan(size * 2 - 1), false, 1)?;
    assert!(!files.path("wired.json").exists());
    run(&files, &plan(size * 2), true, 0)?;
    run(
        &files,
        &format!("version = 1\n{WIRED}limits.max_input_bytes = {}", size - 1),
        true,
        1,
    )?;
    Ok(())
}

#[test]
fn ordered_output_budget_includes_reuse() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    run(&files, &format!("version = 1\n{WIRED}"), false, 0)?;
    let size = fs::metadata(files.path("wired.json"))?.len();
    let second = WIRED.replace("wired.json", "second.json");
    let third = WIRED.replace("wired.json", "third.json");
    let plan = |total| {
        format!(
            "version = 1\nresume = true\n[limits]\nmax_parallel = 2\nmax_total_output_bytes = {total}\n{second}limits.max_output_bytes = {size}\n{third}"
        )
    };
    run(&files, &plan(size * 2), true, 0)?;
    let short = plan(size * 2 - 1);
    run(&files, &short, true, 1)?;
    run(&files, &short, false, 1)?;
    assert!(files.path("second.json").is_file());
    run(&files, &short, false, 1)?;
    assert!(!files.path("third.json").exists());
    assert!(!files.path("third.json.receipt.json").exists());
    Ok(())
}

#[test]
fn rejects_invalid_resource_settings() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    for setting in [
        "max_input_bytes = 0",
        "max_parallel = 1",
        "max_total_input_bytes = 1",
        "max_output_bytes = 33554433",
        "max_output_bytes = 1",
    ] {
        run(
            &files,
            &format!("version = 1\n{WIRED}limits.{setting}"),
            true,
            1,
        )?;
    }
    for setting in [
        "limits.max_total_input_bytes = 0",
        "limits.max_total_output_bytes = 536870913",
    ] {
        run(&files, &format!("version = 1\n{setting}\n{WIRED}"), true, 1)?;
    }
    Ok(())
}

#[test]
fn generated_inputs_share_the_budget() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let size = fs::metadata(files.path("lldp.pcap"))?.len();
    let short = EXTENDED.replace(
        "max_parallel = 2",
        &format!("max_total_input_bytes = {}", size * 3),
    );
    run(&files, &short, false, 1)?;
    assert!(files.path("base.json").exists());
    assert!(!files.path("compare.txt").exists());
    Ok(())
}

#[test]
fn schema_covers_resource_bounds() -> Result<(), Box<dyn Error>> {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../../playbooks/playbook.schema.json"))?;
    for (path, keys) in [
        (
            "/properties/limits",
            [
                ("max_total_input_bytes", 256_u64 << 40),
                ("max_total_output_bytes", 512 << 20),
            ],
        ),
        (
            "/$defs/step/properties/limits",
            [("max_input_bytes", 1 << 40), ("max_output_bytes", 32 << 20)],
        ),
    ] {
        let limits = schema.pointer(path).ok_or("missing limits")?;
        assert_eq!(limits.get("additionalProperties"), Some(&false.into()));
        for (key, maximum) in keys {
            assert_eq!(
                limits.pointer(&format!("/properties/{key}/maximum")),
                Some(&maximum.into())
            );
            assert_eq!(
                limits.pointer(&format!("/properties/{key}/minimum")),
                Some(&1.into())
            );
        }
    }
    Ok(())
}

#[test]
fn step_limits_only_tighten_global_caps() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    for key in ["max_input_bytes", "max_output_bytes"] {
        run(
            &files,
            &format!("version = 1\nlimits.{key} = 1000000\n{WIRED}limits.{key} = 1000001"),
            true,
            1,
        )?;
    }
    let size = fs::metadata(files.path("lldp.pcap"))?.len();
    let plan = format!(
        "version = 1\n[[steps]]\nkind = 'fields'\ncapture = 'lldp.pcap'\ncompare_capture = 'lldp.pcap'\npacket = 1\ncompare = 1\noutput = 'compare.json'\nlimits.max_input_bytes = {size}"
    );
    run(&files, &plan, true, 1)?;
    Ok(())
}

#[test]
fn oversized_baseline_never_publishes() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = EXTENDED.replace(
        "id = \"snapshot\"",
        "id = 'snapshot'\nlimits.max_output_bytes = 1",
    );
    run(&files, &plan, false, 1)?;
    assert!(!files.path("base.json").exists());
    assert!(!files.path("base.json.receipt.json").exists());
    assert!(files.path("fields.json").is_file());
    Ok(())
}
