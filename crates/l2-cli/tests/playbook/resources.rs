use super::{CapturePaths, EXTENDED, WIRED, run};
use std::{collections::BTreeMap, error::Error, fs, io};

#[test]
fn check_verifies_metadata_without_writes() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = format!(
        "version = 1\nresume = true\nplan_output = 'schedule.json'\nmanifest = 'run.json'\nsummary = 'run.html'\n{WIRED}"
    );
    fs::write(files.path("plan.toml"), &plan)?;
    let contents = || {
        fs::read_dir(files.path(""))?
            .map(|entry| {
                let entry = entry?;
                Ok((entry.file_name(), fs::read(entry.path())?))
            })
            .collect::<io::Result<BTreeMap<_, _>>>()
    };
    let check = |code| -> Result<(), Box<dyn Error>> {
        let before = contents()?;
        run(&files, &plan, true, code)?;
        assert_eq!(contents()?, before);
        Ok(())
    };
    check(0)?;
    run(&files, &plan, false, 0)?;
    check(0)?;
    for name in ["schedule.json", "run.json", "run.html"] {
        let path = files.path(name);
        let original = fs::read(&path)?;
        // Keep the length unchanged to exercise the byte comparison
        let mut changed = original.clone();
        *changed.first_mut().ok_or("empty metadata")? ^= 1;
        fs::write(&path, changed)?;
        check(1)?;
        fs::write(path, original)?;
    }
    Ok(())
}

#[test]
fn scheduled_plan_is_immutable() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    let plan = EXTENDED
        .replace("version = 1", "version = 1\nplan_output = 'schedule.json'")
        .replace(
            "id = \"snapshot\"",
            "id = 'snapshot'\nlimits.max_output_bytes = 100000",
        );
    let path = files.path("schedule.json");
    run(&files, &plan, true, 0)?;
    assert!(!path.exists());
    run(&files, &plan, false, 0)?;
    let doc: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
    for (pointer, expected) in [
        ("/version", 1.into()),
        ("/limits/max_parallel", 2.into()),
        ("/batches/0/0/id", "snapshot".into()),
        ("/batches/0/0/kind", "baseline-create".into()),
        ("/batches/0/0/limits/max_output_bytes", 100_000.into()),
        ("/batches/0/1/on_failure", "stop".into()),
        ("/batches/1/0/depends_on/0", "snapshot".into()),
        ("/batches/1/0/baseline", "base.json".into()),
    ] {
        assert_eq!(doc.pointer(pointer), Some(&expected), "{pointer}");
    }
    run(&files, &plan, false, 0)?;
    fs::write(&path, "changed")?;
    run(&files, &plan, false, 1)?;
    assert_eq!(fs::read_to_string(path)?, "changed");
    Ok(())
}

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
        "plan_output = 'wired.json'",
        "plan_output = '../plan.json'",
        "plan_output = 'plan.txt'",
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
    assert_eq!(
        schema.pointer("/properties/plan_output/pattern"),
        Some(&"\\.json$".into())
    );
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
fn publishes_schedule_before_analysis() -> Result<(), Box<dyn Error>> {
    let files = CapturePaths::new()?;
    fs::write(files.path("lldp.pcap"), "invalid")?;
    let plan = format!("version = 1\nplan_output = 'schedule.json'\n{WIRED}");
    run(&files, &plan, false, 1)?;
    let doc: serde_json::Value = serde_json::from_slice(&fs::read(files.path("schedule.json"))?)?;
    assert_eq!(doc.pointer("/batches/0/0/id"), Some(&"step-1".into()));
    assert!(!files.path("wired.json").exists());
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
