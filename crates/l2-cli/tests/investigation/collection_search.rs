//! Search operates on sealed files without the original capture

use super::{Result, run};
use l2_workbench::sha256;
use serde_json::{Value, json};
use std::{fs, path::Path};

fn package(path: &Path, body: &[u8]) -> Result<String> {
    let source = sha256(b"source");
    let archive = sha256(b"zip");
    let digest = sha256(body);
    let mut receipts = String::new();
    for row in [
        json!({"stage":"zip","status":"completed","sha256":archive,"source":{"key":"inbox"}}),
        json!({"stage":"zip_member","status":"completed","archive":archive,"member":3,
          "name_bytes":b"letter.txt","sha256":digest,"length":body.len()}),
        json!({"stage":"http_range","status":"blocked","detail":{"reason":"missing_parts"}}),
    ] {
        receipts.push_str(&row.to_string());
        receipts.push('\n');
    }
    fs::write(
        path.join("report.json"),
        serde_json::to_vec(&json!({
            "source":{"source_id":format!("sha256:{source}"),"unsupported_transport_packets":0},
            "format":"l2solver_collections_v1","receipts_sha256":sha256(receipts.as_bytes()),"receipt_count":3
        }))?,
    )?;
    fs::write(path.join("receipts.jsonl"), receipts)?;
    fs::write(path.join(format!("{digest}.bin")), body)?;
    Ok(source)
}

fn hits(path: &Path, query: Option<&str>, unresolved: bool) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    assert!(run(path, query, unresolved, &mut out)?);
    Ok(serde_json::Deserializer::from_slice(&out)
        .into_iter()
        .collect::<serde_json::Result<_>>()?)
}

#[test]
fn search_names_origins_and_bytes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let body = b"\xffhello\nworld";
    let source = package(root, body)?;
    let rows = hits(root, Some("world"), false)?;
    let [hit] = rows.as_slice() else {
        return Err("missing content hit".into());
    };
    assert_eq!(hit.get("capture_sha256"), Some(&json!(source)));
    assert_eq!(hit.get("member_name"), Some(&json!("letter.txt")));
    assert_eq!(hit.get("content_offset"), Some(&json!(7)));
    assert_eq!(hit.pointer("/archive_origin/key"), Some(&json!("inbox")));
    assert_eq!(hit.pointer("/receipt/member"), Some(&json!(3)));
    assert_eq!(hits(root, Some("letter"), false)?.len(), 1);
    assert_eq!(hits(root, Some("inbox"), false)?.len(), 1);
    assert_eq!(hits(root, Some("world"), true)?, Vec::<Value>::new());
    fs::write(root.join(format!("{}.bin", sha256(body))), b"other")?;
    assert!(hits(root, Some("other"), false).is_err());
    fs::write(root.join("receipts.jsonl"), b"{}\n")?;
    assert!(hits(root, None, true).is_err());
    Ok(())
}

#[test]
fn unresolved_groups_and_nested_paths() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    fs::create_dir(root.join("root"))?;
    let source = package(&root.join("root"), b"sample")?;
    let receipts = sha256(&fs::read(root.join("root/receipts.jsonl"))?);
    let index = |name: &str| {
        fs::write(
            root.join("investigation.json"),
            json!({
                "format":"l2solver_investigation_v1","capture_count":1,
                "captures":[{"sha256":source,"directory":name,"receipts_sha256":receipts}],
                "branches":[{"status":"blocked","reason":"gap"}]
            })
            .to_string(),
        )
    };
    index("root")?;
    assert_eq!(hits(root, None, true)?.len(), 2);
    assert_eq!(hits(root, Some("gap"), true)?.len(), 1);
    index("../root")?;
    assert!(hits(root, None, false).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn index_is_independent_and_supports_compound_queries() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("evidence");
    fs::create_dir(&source)?;
    package(&source, b"\xffhello\nworld")?;
    let path = temp.path().join("catalog.sqlite");
    let mut bytes = Vec::new();
    assert!(super::index(&source, &source.join("inside.sqlite"), &mut bytes).is_err());
    assert!(super::index(&source, &path, &mut bytes)?);
    assert!(super::index(&source, &path, &mut bytes).is_err());
    fs::rename(&source, temp.path().join("offline"))?;
    bytes.clear();
    assert!(super::query(
        &path,
        Some(r#"{"stage":"zip_member","name":"letter","content":"world"}"#),
        false,
        &mut bytes
    )?);
    let hit: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(hit.get("content_offset"), Some(&json!(7)));
    assert_eq!(hit.pointer("/receipt/member"), Some(&json!(3)));
    bytes.clear();
    assert!(super::query(&path, Some("world"), true, &mut bytes)?);
    assert_eq!(bytes.len(), 0);
    assert!(super::query(&path, Some(r#"{"bad":"world"}"#), false, &mut bytes).is_err());
    assert!(super::query(
        &path,
        Some(r#"{"reason":"missing_parts"}"#),
        true,
        &mut bytes
    )?);
    let hit: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(hit.pointer("/receipt/stage"), Some(&json!("http_range")));
    Ok(())
}

#[test]
fn trace_member_through_archive_and_child_capture() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    fs::create_dir(root.join("root"))?;
    let parent = package(&root.join("root"), b"fragment")?;
    let child = sha256(b"child");
    let subdir = root.join(&child);
    fs::create_dir(&subdir)?;
    package(&subdir, b"answer")?;
    let report = subdir.join("report.json");
    fs::write(
        &report,
        fs::read_to_string(&report)?.replace(&parent, &child),
    )?;
    let captures = [("root",&parent),(child.as_str(),&child)].map(|(dir,digest)| -> Result<Value> {
        Ok(json!({"directory":dir,"sha256":digest,"receipts_sha256":sha256(&fs::read(root.join(dir).join("receipts.jsonl"))?)}))
    });
    let captures = captures.into_iter().collect::<Result<Vec<_>>>()?;
    fs::write(root.join("investigation.json"),json!({"format":"l2solver_investigation_v1","capture_count":2,"captures":captures,
      "branches":[{"parent":parent,"sha256":child,"status":"completed","parts":[{"archive":sha256(b"zip"),"manifest":sha256(b"fragment"),"digest":sha256(b"fragment")}]}]}).to_string())?;
    let mut out = Vec::new();
    assert!(super::provenance(root, &sha256(b"answer"), &mut out)?);
    let hits = serde_json::Deserializer::from_slice(&out)
        .into_iter::<Value>()
        .collect::<serde_json::Result<Vec<_>>>()?;
    assert!(
        hits.iter()
            .any(|v| v.pointer("/receipt/stage") == Some(&json!("branch")))
    );
    assert!(
        hits.iter()
            .any(|v| v.get("capture_sha256") == Some(&json!(parent))
                && v.pointer("/receipt/stage") == Some(&json!("zip")))
    );
    assert!(
        !hits
            .iter()
            .any(|v| v.pointer("/receipt/stage") == Some(&json!("http_range")))
    );
    Ok(())
}

#[test]
fn trace_direct_download_through_http_assembly() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let payload = b"pcap bytes";
    let digest = sha256(payload);
    let source = sha256(b"capture");
    fs::write(root.join(format!("{digest}.download")), payload)?;
    let rows = [
        json!({"stage":"flow","status":"completed","flow":7}),
        json!({"stage":"http","status":"completed","key":"file","source":{"flow":7}}),
        json!({"stage":"assembly","status":"completed","key":"file","kind":"http"}),
        json!({"stage":"download","status":"completed","source":{"key":"file"},"length":payload.len(),"sha256":digest}),
    ];
    let mut receipts = String::new();
    for row in &rows {
        receipts.push_str(&row.to_string());
        receipts.push('\n');
    }
    fs::write(root.join("receipts.jsonl"), &receipts)?;
    fs::write(root.join("report.json"),json!({"source":{"source_id":format!("sha256:{source}")},
        "format":"l2solver_collections_v1","receipts_sha256":sha256(receipts.as_bytes()),"receipt_count":rows.len()}).to_string())?;
    assert_eq!(hits(root, Some("pcap bytes"), false)?.len(), 1);
    let mut output = Vec::new();
    super::provenance(root, &digest, &mut output)?;
    assert_eq!(
        output
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .count(),
        5
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn unresolved_prioritizes_children_and_filters_both_sources() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let tree = temp.path().join("tree");
    let root = tree.join("root");
    fs::create_dir_all(&root)?;
    let source = sha256(b"source");
    let rows = [
        json!({"stage":"http_body","status":"negative","reason":"not_a_download"}),
        json!({"stage":"flow","status":"inconclusive","flow":1}),
        json!({"stage":"http","status":"blocked","detail":{"flow":1,"reason":"incomplete_response"}}),
        json!({"stage":"http_range","status":"blocked","detail":{"reason":"missing_parts"}}),
        json!({"stage":"flow","status":"negative","flow":2}),
        json!({"stage":"zip","status":"blocked","detail":{"reason":"invalid_archive","sha256":sha256(b"bad")}}),
    ];
    let mut receipts = String::new();
    for row in &rows {
        receipts.push_str(&row.to_string());
        receipts.push('\n');
    }
    let hash = sha256(receipts.as_bytes());
    fs::write(root.join("receipts.jsonl"), receipts)?;
    let report = json!({"format":"l2solver_collections_v1","source":{"source_id":format!("sha256:{source}"),"unsupported_transport_packets":17},
        "receipts_sha256":hash,"receipt_count":rows.len(),
        "stages":{"http_body":{"negative":1},"flow":{"inconclusive":1,"negative":1},"http":{"blocked":1},"http_range":{"blocked":1},"zip":{"blocked":1}}});
    fs::write(root.join("report.json"), report.to_string())?;
    let branch = json!({"status":"blocked","reason":"depth_limit","parent":source,"sha256":sha256(b"child"),"parts":[]});
    fs::write(tree.join("investigation.json"),json!({"format":"l2solver_investigation_v1","capture_count":1,
        "captures":[{"sha256":source,"directory":"root","receipts_sha256":hash}],"branches":[branch]}).to_string())?;
    let db = temp.path().join("catalog.sqlite");
    super::index(&tree, &db, &mut Vec::new())?;
    let mut expected = super::Limitations::default();
    expected.observe_report(&report)?;
    expected.observe_branch(&branch)?;
    for path in [&tree, &db] {
        let list = |filter, summary| -> Result<Vec<Value>> {
            let mut out = Vec::new();
            assert!(super::unresolved(path, filter, summary, &mut out)?);
            Ok(serde_json::Deserializer::from_slice(&out)
                .into_iter()
                .collect::<serde_json::Result<_>>()?)
        };
        let all = list(None, false)?;
        assert_eq!(all.len(), 7);
        assert_eq!(
            all.first().and_then(|row| row.get("reason")),
            Some(&json!("depth_limit"))
        );
        assert_eq!(
            all.last().and_then(|row| row.get("status")),
            Some(&json!("negative"))
        );
        let blockers = list(Some("blocked"), false)?;
        assert_eq!(blockers.len(), 4);
        assert!(
            blockers
                .iter()
                .all(|row| row.get("status") == Some(&json!("blocked")))
        );
        let counts = list(None, true)?;
        let [summary] = counts.as_slice() else {
            return Err("expected one summary".into());
        };
        assert_eq!(summary, &json!(expected));
        assert_eq!(summary.get("blocked_upstream"), Some(&json!(3)));
        assert_eq!(summary.get("blocked_branches"), Some(&json!(1)));
        assert_eq!(summary.get("depth_limited_branches"), Some(&json!(1)));
        assert_eq!(
            summary.get("unsupported_transport_packets"),
            Some(&json!(17))
        );
        assert_eq!(
            list(Some("blocked"), true)?
                .first()
                .and_then(|r| r.get("total")),
            Some(&json!(4))
        );
    }
    Ok(())
}
