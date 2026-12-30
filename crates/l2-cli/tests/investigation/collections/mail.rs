use super::{Connection, Result, Value, assemble, json, mail, prepare};
use crate::investigation::collections::streams::{endpoint, stream};
use l2_workbench::reconstruction::Origin;

const HELLO: &str = "EHLO bay.test\r\n";
const ENVELOPE: &str = "MAIL FROM:<a@bay.test>\r\nRCPT TO:<b@bay.test>\r\nDATA\r\n";
const MIME: &str = "Content-Type: message/partial; id=\"m@bay.test\"; number=1; total=1";

// Split a contiguous run across packets and preserve an identical retransmission
fn collect(wire: &str, split: usize) -> Result<Connection> {
    let length = wire.len();
    let origin = |packet, offset, length| Origin {
        packet,
        frame_offset: 54,
        offset,
        length,
    };
    let mut stream = stream(endpoint(1, 3100), endpoint(2, 2525), 8, wire.as_bytes());
    stream.packets.extend([9, 10]);
    stream.origins = vec![
        origin(8, 0, split),
        origin(9, split, length - split),
        origin(10, split, length - split),
    ];
    let db = Connection::open_in_memory()?;
    prepare(&db)?;
    mail(&db, 42, &stream)?;
    Ok(db)
}

fn receipt(db: &Connection, index: usize) -> Result<Value> {
    let raw: String = db.query_row("SELECT receipt FROM parts WHERE start=?1", [index], |row| {
        row.get(0)
    })?;
    Ok(serde_json::from_str(&raw)?)
}

#[test]
fn multiple_envelopes_preserve_exact_wire_spans() -> Result<()> {
    let prefix = format!(
        "{HELLO}{ENVELOPE}Content-Type: text/plain\r\n\r\nDATA\r\n.\r\n{ENVELOPE}Content-Type: message/partial; id=\"m@bay.test\"; number=1; total=2\r\n\r\n"
    );
    let first = ".first\r\nplain\r\n";
    let second = "..next\r\n";
    let suffix = format!(
        ".\r\n{ENVELOPE}Content-Type: message/partial; id=\"m@bay.test\"; number=2; total=2\r\n\r\n"
    );
    let wire = format!("{prefix}.{first}.{second}{suffix}tail\r\n.\r\nQUIT\r\n");
    let a = prefix.len() + 1;
    let b = a + first.len() + 1;
    let c = b + second.len() + suffix.len();
    let split = a + 2;
    let db = collect(&wire, split)?;
    assert_eq!(
        assemble(&db, "mail", "m@bay.test")?.ok_or("missing message")?,
        format!("{first}{second}tail\r\n").as_bytes()
    );
    let source = receipt(&db, 1)?;
    assert_eq!(
        source.get("ranges"),
        Some(&json!([
            {"offset":a,"length":first.len()}, {"offset":b,"length":second.len()}
        ]))
    );
    assert_eq!(
        source.get("packets"),
        Some(&json!([
            [8, 54 + a, a, 2],
            [9, 54, split, first.len() - 2],
            [10, 54, split, first.len() - 2],
            [9, 54 + b - split, b, second.len()],
            [10, 54 + b - split, b, second.len()]
        ]))
    );
    // An unmodified body keeps the original receipt shape
    assert_eq!(
        receipt(&db, 2)?,
        json!({"flow":42,"range":{"offset":c,"length":6},
        "packets":[[9,54+c-split,c,6],[10,54+c-split,c,6]]})
    );
    Ok(())
}

fn blocked(wire: &str) -> Result<Value> {
    let db = collect(wire, HELLO.len())?;
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM parts", [], |row| row
            .get::<_, usize>(0))?,
        0,
        "{} wire bytes",
        wire.len()
    );
    let event: String = db.query_row("SELECT body FROM events", [], |row| row.get(0))?;
    let event: Value = serde_json::from_str(&event)?;
    assert_eq!(event.get("stage"), Some(&json!("message_partial")));
    assert_eq!(event.get("status"), Some(&json!("blocked")));
    assert_eq!(event.pointer("/detail/flow"), Some(&json!(42)));
    Ok(event)
}

#[test]
fn missing_terminator_never_supplies_a_part() -> Result<()> {
    for tail in ["", ".", ".\r"] {
        let event = blocked(&format!("{HELLO}{ENVELOPE}{MIME}\r\n\r\nbody\r\n{tail}"))?;
        assert_eq!(
            event.pointer("/detail/reason"),
            Some(&json!("missing_terminator"))
        );
    }
    Ok(())
}

#[test]
fn ambiguous_or_malformed_partial_headers_are_blocked() -> Result<()> {
    for head in [
        format!("{MIME}; ID=\"other\""),
        format!("{MIME}; NUMBER=1"),
        format!("{MIME}; total=2"),
        format!("{MIME}\r\ncontent-type: text/plain"),
        format!("{MIME}\r\ncontent-type : message/partial; id=other; number=1; total=1"),
        format!("{MIME}\r\ncontent-type message/partial; id=other; number=1; total=1"),
        format!("{MIME}; id*=utf-8''other"),
        format!("{MIME};\r\n ID=\"other\""),
        MIME.replace("id=", "id\u{a0}="),
        MIME.replace("\"m@bay.test\"", "\"\""),
        MIME.replace("\"m@bay.test\"", "m other"),
        MIME.replace("\"m@bay.test\"", "\"m\"other\""),
        MIME.replace("\"m@bay.test\"", "\"unclosed"),
        MIME.replace("number=1", "number=2"),
        MIME.replace("number=1", "number=+1"),
    ] {
        blocked(&format!("{HELLO}{ENVELOPE}{head}\r\n\r\nbody\r\n.\r\n"))?;
    }
    Ok(())
}

#[test]
fn data_line_inside_an_unrelated_stream_is_ignored() -> Result<()> {
    let db = collect(
        &format!("POST / HTTP/1.1\r\n\r\nDATA\r\n{MIME}\r\n\r\nbody\r\n.\r\n"),
        5,
    )?;
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM parts", [], |row| row
            .get::<_, usize>(0))?,
        0
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM events", [], |row| row
            .get::<_, usize>(0))?,
        0
    );
    Ok(())
}

#[test]
fn malformed_data_does_not_hide_a_later_valid_envelope() -> Result<()> {
    let wire = format!(
        "{HELLO}{ENVELOPE}{MIME}\r\n\r\n.broken\r\n.\r\n{ENVELOPE}Content-Type: message/partial;\r\n id=\"a;b\"; number=1; total=1\r\n\r\nok\r\n.\r\n"
    );
    let db = collect(&wire, HELLO.len())?;
    assert_eq!(
        assemble(&db, "mail", "a;b")?.ok_or("missing valid part")?,
        b"ok\r\n"
    );
    let event: String = db.query_row("SELECT body FROM events ORDER BY id LIMIT 1", [], |row| {
        row.get(0)
    })?;
    assert_eq!(
        serde_json::from_str::<Value>(&event)?.get("status"),
        Some(&json!("blocked"))
    );
    Ok(())
}

#[test]
fn excessive_dot_stuffing_is_reported_without_partial_bytes() -> Result<()> {
    // A repeat doubles the number of witnesses even when the range list fits
    for count in [6_000, 65_536] {
        let lines = "..\r\n".repeat(count);
        let event = blocked(&format!("{HELLO}{ENVELOPE}{MIME}\r\n\r\n{lines}.\r\n"))?;
        assert_eq!(
            event.pointer("/detail/reason"),
            Some(&json!("mail_receipt_limit"))
        );
    }
    Ok(())
}

#[test]
fn unfinished_trailer_preserves_preceding_part() -> Result<()> {
    let wire = format!(
        "{HELLO}{ENVELOPE}{MIME}\r\n\r\nok\r\n.\r\n{ENVELOPE}{MIME}\r\n\r\ntruncated\r\n.\r"
    );
    let db = collect(&wire, HELLO.len())?;
    assert_eq!(
        assemble(&db, "mail", "m@bay.test")?.ok_or("missing valid part")?,
        b"ok\r\n"
    );
    let event: String = db.query_row("SELECT body FROM events ORDER BY id LIMIT 1", [], |row| {
        row.get(0)
    })?;
    assert_eq!(
        serde_json::from_str::<Value>(&event)?.pointer("/detail/reason"),
        Some(&json!("missing_terminator"))
    );
    Ok(())
}

#[test]
fn gaps_and_conflicts_are_independent() -> Result<()> {
    for (kind, first, third, total, unit) in [
        ("mail", 1, 3, 3, "sequence_number"),
        ("http", 0, 2, 3, "byte"),
    ] {
        let db = Connection::open_in_memory()?;
        prepare(&db)?;
        for (start, data) in [(first, b"a"), (third, b"c"), (third, b"c")] {
            super::record(
                &db,
                kind,
                "parts",
                "label",
                &super::Part { start, total, data },
                &json!({}),
            )?;
        }
        let reports = || -> Result<Vec<Value>> {
            db.execute("DELETE FROM events", [])?;
            assert!(assemble(&db, kind, "parts")?.is_none());
            let mut q = db.prepare(
                "SELECT body FROM events WHERE json_extract(body,'$.status')='blocked' ORDER BY id",
            )?;
            let mut rows = q.query([])?;
            let mut details = Vec::new();
            while let Some(row) = rows.next()? {
                let item: Value = serde_json::from_str(row.get_ref(0)?.as_str()?)?;
                details.push(item.get("detail").ok_or("missing diagnostic")?.clone());
            }
            Ok(details)
        };
        let gap = reports()?;
        assert_eq!(gap.len(), 1);
        assert_eq!(
            gap.first().ok_or("missing gap")?.get("reason"),
            Some(&json!("missing_parts"))
        );
        assert_eq!(
            gap.first().ok_or("missing gap")?.get("missing"),
            Some(&json!({"unit":unit,"start":first+1,"end_exclusive":third}))
        );
        // A contradictory repeat beyond the gap must still be detected
        super::record(
            &db,
            kind,
            "parts",
            "label",
            &super::Part {
                start: third,
                total,
                data: b"x",
            },
            &json!({}),
        )?;
        let mixed = reports()?;
        assert_eq!(mixed.len(), 2);
        assert_eq!(
            mixed.last().ok_or("missing conflict")?.get("reason"),
            Some(&json!("conflicting_parts"))
        );
    }
    Ok(())
}
