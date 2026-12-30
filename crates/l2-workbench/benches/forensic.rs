//! Run with `cargo bench -p l2-workbench --bench forensic`

use criterion::{BatchSize, Criterion};
use l2_workbench::{
    evidence::{DiskGraph, EdgeFilter, EvidenceStatus, GraphRead, Node},
    job::{
        Job, RecoveryFunnelAdmission, RecoveryFunnelIdentity, RecoveryFunnelInput,
        RecoveryFunnelRegistration,
    },
};
use serde_json::json;
use std::{error::Error, hint::black_box, io, time::Duration};
use tempfile::TempDir;

fn empty_graph() -> io::Result<(DiskGraph, TempDir)> {
    let directory = tempfile::tempdir()?;
    let graph = DiskGraph::create(&directory.path().join("evidence.db"))?;
    Ok((graph, directory))
}

fn graph_benchmarks(c: &mut Criterion) -> io::Result<()> {
    let inputs: Vec<_> = (1..=256).collect();
    let reports = 257..=272;
    let nodes: Vec<_> = (1..=272)
        .map(|id| Node {
            id,
            kind: if reports.contains(&id) {
                "report"
            } else {
                "frame"
            }
            .into(),
            blob: None,
            ranges: Vec::new(),
            details: json!({"sequence": id}),
        })
        .collect();
    let insert = |graph: &mut DiskGraph| {
        graph.transaction(|batch| {
            for node in &nodes {
                batch.add_node(node)?;
            }
            for report in reports.clone() {
                batch.add_origins(
                    report,
                    &inputs,
                    "input",
                    EvidenceStatus::Observed,
                    "ordered",
                )?;
            }
            Ok(())
        })
    };

    c.bench_function("graph/commit_272_nodes_4096_links", |b| {
        // Keep creation, schema setup and disposal outside the transaction timing
        b.iter_batched(
            empty_graph,
            |fixture| {
                let result = fixture.and_then(|(mut graph, directory)| {
                    insert(&mut graph)?;
                    Ok((graph, directory))
                });
                assert!(
                    result.is_ok(),
                    "graph transaction failed: {:?}",
                    result.as_ref().err()
                );
                result
            },
            BatchSize::PerIteration,
        );
    });

    // Keep the tuple intact so SQLite closes before its directory is removed
    let mut fixture = empty_graph()?;
    let graph = &mut fixture.0;
    insert(graph)?;
    graph.verify()?;
    c.bench_function("graph/ordered_page_64", |b| {
        // Seek into the final report to exercise nonzero cursor handling
        b.iter(|| {
            let rows = graph.edge_page(EdgeFilter::From(272), black_box(4000), 64);
            assert!(
                matches!(&rows, Ok(page) if page.len() == 64),
                "invalid page: {rows:?}"
            );
            rows
        });
    });
    Ok(())
}

fn progress_line(job: &Job) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(serde_json::to_vec(&job.progress_snapshot()?)?)
}

fn progress_benchmarks(c: &mut Criterion) -> Result<(), Box<dyn Error>> {
    let job = Job::new("forensic progress");
    let inputs: Vec<_> = (1..=128)
        .map(|id| RecoveryFunnelInput {
            node_id: id,
            session_node_id: id,
        })
        .collect();
    for count in 1..=64 {
        job.register_recovery_cohort(RecoveryFunnelRegistration {
            identity: RecoveryFunnelIdentity {
                source_sha256: [1; 32],
                cohort_sha256: [count; 32],
            },
            inputs: &inputs,
            total_inputs: inputs.len(),
            admission: RecoveryFunnelAdmission::Unknown,
        })?;
        if matches!(count, 1 | 64) {
            c.bench_function(&format!("progress/json_cohorts_{count}"), |b| {
                b.iter(|| {
                    let line = progress_line(&job);
                    assert!(line.is_ok(), "progress encoding failed: {line:?}");
                    line
                });
            });
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut criterion = Criterion::default()
        .sample_size(10)
        .warm_up_time(Duration::from_millis(250))
        .measurement_time(Duration::from_secs(1))
        .configure_from_args();
    graph_benchmarks(&mut criterion)?;
    progress_benchmarks(&mut criterion)?;
    criterion.final_summary();
    drop(criterion);
    Ok(())
}
