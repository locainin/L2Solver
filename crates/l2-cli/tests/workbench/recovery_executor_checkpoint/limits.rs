use super::{
    checkpoint,
    test_support::{MIB, TestResult, open_cache, stage_key},
};
use crate::arguments::RecoveryOptions;
use crate::workbench::recovery_executor::{RecoveryExecutionError, resume::RecoveryResume};
use l2_workbench::{
    derivation::DerivationError,
    job::{JobError, MemoryBudget, MemoryClass},
    protocol::{
        RecordError, RelationalCursorError, RelationalReplayHistory, RelationalTransformError,
    },
    recovery::{RecoveryError, RecoveryStage},
};
use serde::{Serialize, Serializer};
use serde_json::json;

struct FailsToSerialize;

impl Serialize for FailsToSerialize {
    fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom(
            "intentional serialization failure",
        ))
    }
}

#[test]
fn checkpoint_encoding_distinguishes_byte_limits_from_memory_and_serializer_errors() -> TestResult {
    let value = json!({"payload": [1, 2, 3]});
    let size = checkpoint::encode(&value, 1, None)
        .err()
        .ok_or("size limit was ignored")?;
    assert_eq!(
        checkpoint::unavailable_reason(&size),
        Some(checkpoint::CheckpointUnavailable::SizeLimit)
    );
    let wrapped = RecoveryExecutionError::Operational {
        stage: RecoveryStage::TransformDiscovery,
        source: Box::new(std::io::Error::other(
            checkpoint::CheckpointUnavailable::SizeLimit,
        )),
    };
    assert_eq!(
        checkpoint::unavailable_reason(&wrapped),
        Some(checkpoint::CheckpointUnavailable::SizeLimit)
    );
    let history_limit = checkpoint::encode(&RelationalReplayHistory::new(1024), 1, None)
        .err()
        .ok_or("history size limit was ignored")?;
    assert_eq!(
        checkpoint::unavailable_reason(&history_limit),
        Some(checkpoint::CheckpointUnavailable::SizeLimit)
    );
    let denied = checkpoint::encode(&value, 1024, Some(&MemoryBudget::new(0)))
        .err()
        .ok_or("memory denial was ignored")?;
    assert_eq!(checkpoint::unavailable_reason(&denied), None);
    let invalid = checkpoint::encode(&FailsToSerialize, 1024, None)
        .err()
        .ok_or("serializer failure was ignored")?;
    assert_eq!(checkpoint::unavailable_reason(&invalid), None);
    Ok(())
}

#[test]
fn optional_cache_propagates_wrapped_resource_failures() -> TestResult {
    let dir = tempfile::tempdir()?;
    let cache = open_cache(dir.path(), MIB)?;
    let mut lease = cache.lease(&stage_key("allocation_failure", "a", &json!({}))?)?;
    let options = RecoveryOptions {
        strict_cache: false,
        ..RecoveryOptions::default()
    };
    let reserve_error = Vec::<u8>::new()
        .try_reserve(usize::MAX)
        .err()
        .ok_or("capacity unexpectedly fit")?;
    let memory_error = MemoryBudget::new(0)
        .try_reserve(MemoryClass::Executor, 1)
        .err()
        .ok_or("memory budget unexpectedly admitted")?;
    let sources: Vec<Box<dyn std::error::Error>> = vec![
        Box::new(reserve_error),
        Box::new(RecoveryError::AllocationFailed),
        Box::new(RelationalCursorError::<RecoveryExecutionError>::AllocationFailed),
        Box::new(RelationalTransformError::AllocationFailed),
        Box::new(RecordError::AllocationFailed),
        Box::new(DerivationError::AllocationFailed),
        Box::new(memory_error),
        Box::new(JobError::Cancelled),
        Box::new(std::io::Error::other(RecoveryError::AllocationFailed)),
    ];
    for source in sources {
        let mut resume = RecoveryResume::new(&mut lease, &options, None);
        let error = RecoveryExecutionError::Operational {
            stage: RecoveryStage::TransformDiscovery,
            source,
        };
        assert!(resume.invalid(error, None).is_err());
    }
    let mut resume = RecoveryResume::new(&mut lease, &options, None);
    assert!(
        resume
            .invalid(RecoveryError::InvalidCheckpoint.into(), None)
            .is_ok()
    );
    Ok(())
}
