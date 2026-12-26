use crate::journal::support::{open_db, reverse_recipe};
use crate::support::TestResult;
use l2_workbench::{
    evidence::Case,
    journal::{
        Check, CheckKind, CheckOutcome, DerivationInput, Event, Hypothesis, Journal, JournalOptions,
    },
    sha256,
};
use serde_json::{Value, json};
use std::io::Write;

pub(super) fn model() -> Hypothesis {
    Hypothesis {
        title: "candidate".into(),
        input: json!({"source":"capture"}),
        operation: json!({"kind":"inspect"}),
        assumptions: vec!["frame order is preserved".into()],
    }
}

pub(super) fn check() -> Check {
    check_with_outcome(CheckOutcome::Pass)
}

pub(super) fn check_with_outcome(outcome: CheckOutcome) -> Check {
    Check {
        kind: CheckKind::Independent,
        outcome,
        explanation: "retained independent check".into(),
    }
}

pub(super) fn event(packet: u64) -> Event {
    Event {
        source: "capture-sha256".into(),
        scope: "offline".into(),
        packet,
        kind: "packet_test".into(),
        actor: None,
        peer: None,
        clock: None,
        ticks: None,
        fields: json!({"frame":packet}),
        ranges: Vec::new(),
    }
}

pub(super) fn tshark_report(
    source_hash: &str,
    packet_numbers: &[u64],
) -> Result<Vec<u8>, serde_json::Error> {
    let mut count_output = Vec::new();
    for number in 1..=packet_numbers.len() {
        writeln!(&mut count_output, "{number}").map_err(serde_json::Error::io)?;
    }
    let packets: Vec<Value> = packet_numbers
        .iter()
        .map(|packet_number| {
            json!({
                "packet_number":packet_number,
                "tool_derived":true,
                "fields":{"frame":{"frame.number":packet_number},"tcp":{"tcp.payload":"aabb"}},
                "reassembled_fields":["tcp.payload"]
            })
        })
        .collect();
    serde_json::to_vec(&json!({
        "schema_version":2,
        "source":{"label":"capture.pcap","length":7,"sha256":source_hash},
        "source_packet_count":{"count":packet_numbers.len(),"output_sha256":sha256(&count_output)},
        "provenance":{
            "source_change_verified":true,
            "tool_derived":true,
            "tls_decryption":"disabled",
            "physical_byte_ranges":"not_reported"
        },
        "tool":{
            "executable_requested":"tshark",
            "executable":"test-bin/tshark",
            "executable_bytes":1,
            "executable_sha256":sha256(b"tool"),
            "version":"TShark (Wireshark) 4.4.0",
            "budgets":{
                "timeout_seconds":1,
                "combined_input_bytes":7,
                "metadata_stdout_bytes_per_phase":1,
                "json_output_bytes":1,
                "diagnostic_bytes_per_phase":1
            },
            "profile":{
                "name":"l2solver-offline",
                "preferences_sha256":sha256(b"preferences"),
                "name_resolution":"disabled_by_-n",
                "reassembly_preferences":["tcp.desegment_tcp_streams=TRUE"],
                "process_environment":"isolated",
                "tls_keylog":null
            },
            "plugins":[],
            "plugin_inventory_sha256":sha256(b"plugins"),
            "version_output_sha256":sha256(b"version"),
            "effective_preferences_sha256":sha256(b"effective preferences"),
            "effective_preferences_count":1,
            "verified_profile_preferences":{"tcp.desegment_tcp_streams":"TRUE"},
            "invocations":[
                {"phase":"packet_count","argv":[
                    "-n","-C","l2solver-offline","--disable-all-protocols",
                    "-r","<source-snapshot>","-T","fields","-e","frame.number"
                ]},
                {"phase":"decode","argv":[
                    "-n","-2","-q","-C","l2solver-offline",
                    "-r","<source-snapshot>","-T","json","--no-duplicate-keys"
                ]}
            ],
            "diagnostics":[]
        },
        "output_sha256":sha256(b"decoded output"),
        "packets":packets
    }))
}

pub(super) fn create_legacy_fixture(
    path: &std::path::Path,
    version: u32,
    outcome: CheckOutcome,
) -> TestResult<(String, String)> {
    let mut case = Case::new();
    let node = case.add_bytes_node("sample", b"abc", Vec::new(), json!({}))?;
    let mut journal = Journal::create(path, &case, JournalOptions::default())?;
    let hypothesis = journal.record(&model())?;
    journal.record_check(
        &hypothesis,
        &check_with_outcome(outcome),
        b"retained check evidence",
    )?;
    let derived = journal.derive(DerivationInput::BaseNode(node), &reverse_recipe())?;
    journal.record_event(&event(1))?;
    drop(journal);

    downgrade_legacy_schema(path, version)?;
    Ok((hypothesis, derived))
}

pub(super) fn downgrade_legacy_schema(path: &std::path::Path, version: u32) -> TestResult {
    let connection = open_db(path)?;
    connection.execute_batch(
        "PRAGMA foreign_keys=OFF;
         DROP TABLE event_receipts;
         DROP TABLE tool_receipts;",
    )?;
    let (cols, col_defs) = if version == 1 {
        (
            "id,hypothesis,value,evidence",
            "id INTEGER PRIMARY KEY CHECK(id>0), hypothesis TEXT NOT NULL REFERENCES hypotheses(id), value TEXT NOT NULL, evidence TEXT NOT NULL REFERENCES objects(sha256)",
        )
    } else {
        (
            "id,hypothesis,identity,value,evidence",
            "id INTEGER PRIMARY KEY CHECK(id>0), hypothesis TEXT NOT NULL REFERENCES hypotheses(id), identity TEXT NOT NULL, value TEXT NOT NULL, evidence TEXT NOT NULL REFERENCES objects(sha256)",
        )
    };
    connection.execute_batch(&format!(
        "ALTER TABLE checks RENAME TO checks_current;
         CREATE TABLE checks({col_defs}) STRICT;
         INSERT INTO checks({cols}) SELECT {cols} FROM checks_current;
         DROP TABLE checks_current;
         PRAGMA user_version={version};"
    ))?;
    Ok(())
}
