use super::*;

#[test]
fn rule_retention_follows_gate_status_and_search_coverage() {
    for (status, complete, keep) in [
        (GateStatus::ArtifactValidated, false, true),
        (GateStatus::StructurallySupported, false, false),
        (GateStatus::StructurallySupported, true, true),
        (GateStatus::Pending, true, false),
        (GateStatus::Contradicted, true, false),
    ] {
        assert_eq!(should_retain_rule(status, complete), keep);
    }
}

#[test]
fn decoded_frames_exact_mapping_rejections_and_cancellation() -> TestResult {
    let sess = session(1);
    let ctx = message_context(&sess);
    let frames = decode_mapping(&sess, &ctx, &[(101, 3, 10, 0, 7)], None)?;
    let f = frames.first().ok_or("decoded mapping produced no frame")?;
    assert_eq!(f.input_node_id, 101);
    assert_eq!(f.bytes, b"hdrPLAINTXtail");
    assert_eq!(f.payload_range, ByteRange { start: 3, end: 10 });
    assert_eq!(f.preserved_header_end, Some(3));
    assert_eq!(f.stream_offset, 500);
    assert_eq!(f.transformed_output_sha256, sha256(b"PLAINTX"));

    let invalid: [(&str, &[MapSpec]); 6] = [
        ("gap", &[(101, 3, 6, 0, 3), (102, 3, 6, 4, 7)]),
        ("overlap", &[(101, 3, 7, 0, 4), (102, 3, 7, 3, 7)]),
        ("reversed", &[(101, 10, 3, 0, 7)]),
        ("out-oob", &[(101, 3, 11, 0, 8)]),
        ("src-oob", &[(101, 3, 5, 0, 2), (102, 12, 17, 2, 7)]),
        ("dup-id", &[(101, 3, 6, 0, 3), (101, 6, 10, 3, 7)]),
    ];
    for (label, specs) in invalid {
        assert!(decode_mapping(&sess, &ctx, specs, None).is_err(), "{label}");
    }
    for (label, src, scope, sid) in [
        ("source", "other-source", "scope", 1),
        ("scope", "source", "other-scope", 1),
        ("session", "source", "scope", 2),
    ] {
        let mut other = ctx.clone();
        (other.source, other.scope, other.session) = (src.to_owned(), scope.to_owned(), sid);
        assert!(
            decode_mapping(&sess, &other, &[(101, 3, 10, 0, 7)], None).is_err(),
            "{label}"
        );
    }

    let job = Job::new("decoded frame cancellation regression");
    job.request_cancel();
    assert!(decode_mapping(&sess, &ctx, &[(101, 3, 10, 0, 7)], Some(&job)).is_err());
    let err = decode_mapping(&sess, &ctx, &[(101, 3, 10, 0, 8)], Some(&job))
        .err()
        .and_then(|e| e.downcast::<RecoveryExecutionError>().ok());
    assert!(matches!(
        err.as_deref(),
        Some(RecoveryExecutionError::Job(JobError::Cancelled))
    ));
    Ok(())
}

#[test]
fn evaluator_cache_does_not_reuse_a_plan_for_changed_transformed_bytes() -> TestResult {
    let sessions = [session(1), session(2), session(3)];
    let eval_ctx = RelationalTransformEvaluationContext {
        discovery_sessions: sessions.get(..2).ok_or("disc")?,
        heldout_sessions: sessions.get(2..).ok_or("held")?,
        work_bytes_remaining: 1,
    };
    let (samples, stored): (Vec<_>, Vec<_>) = [101, 102, 103]
        .into_iter()
        .zip(&sessions)
        .map(|(id, s)| {
            mk_sample(
                id,
                &message_context(s),
                s.session,
                s.session,
                0,
                b"HEADxxxxx",
            )
        })
        .unzip();
    let mut gate = CandidateGate::new(
        &samples,
        &stored,
        false,
        RecordSchemaProposalLimits::default(),
        ArtifactValidationPolicy::default(),
        None,
    );
    for (label, bytes, hit) in [
        ("first", &b"alpha"[..], false),
        ("repeated", &b"alpha"[..], true),
        ("second", &b"bravo"[..], false),
    ] {
        let (cand, outs) = candidate_with_outputs(bytes, &sessions);
        let disc = outs.get(..2).ok_or("disc")?;
        let held = outs.get(2..).ok_or("held")?;
        let eval = gate.evaluate(&eval_ctx, &cand, disc, held)?;
        let actual_hit = eval.assessment.details.get("schema_plan_cache_hit");
        assert_eq!(eval.assessment.status, GateStatus::Pending, "{label}");
        assert_eq!(actual_hit, Some(&Value::Bool(hit)), "{label}");
    }
    Ok(())
}
