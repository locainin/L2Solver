use super::super::{
    Executor, RecoveryCandidateId, RecoveryExecutionError, RecoveryOmission, RecoveryTask,
};
use l2_workbench::recovery::{BudgetCheck, RecoveryResource, RecoveryResult};

impl Executor<'_> {
    pub(in crate::workbench::recovery_executor) fn charge_work(
        &mut self,
        candidate_id: RecoveryCandidateId,
        task: &RecoveryTask,
        origins: &[u64],
        requested: usize,
    ) -> Result<bool, RecoveryExecutionError> {
        let record_phase_task = matches!(
            task,
            RecoveryTask::RecordDiscovery | RecoveryTask::AssembleRecords(_)
        );
        if record_phase_task
            && !self.check_record_phase_work(Some(candidate_id), task, origins, requested)?
        {
            return Ok(false);
        }
        let check = self.coordinator.charge_work(candidate_id, requested)?;
        self.apply_budget_check(check, task, origins, record_phase_task.then_some(requested))
    }

    pub(in crate::workbench::recovery_executor) fn charge_record_case_work(
        &mut self,
        requested: usize,
    ) -> Result<bool, RecoveryExecutionError> {
        let task = RecoveryTask::RecordDiscovery;
        if !self.check_record_phase_work(None, &task, &[], requested)? {
            return Ok(false);
        }
        let check = self.coordinator.charge_case_work(requested);
        self.apply_budget_check(check, &task, &[], Some(requested))
    }

    fn apply_budget_check(
        &mut self,
        check: BudgetCheck,
        task: &RecoveryTask,
        origins: &[u64],
        record_phase_charge: Option<usize>,
    ) -> Result<bool, RecoveryExecutionError> {
        match check {
            BudgetCheck::WithinBudget => {
                if let Some(requested) = record_phase_charge {
                    self.record_phase_work_charged = self
                        .record_phase_work_charged
                        .checked_add(requested)
                        .ok_or_else(|| {
                            RecoveryExecutionError::InvalidPolicy(
                                "record phase work counter overflowed".to_owned(),
                            )
                        })?;
                }
                Ok(true)
            }
            BudgetCheck::Exhausted {
                resource,
                limit,
                used,
                requested,
            } => {
                self.omissions.push(RecoveryOmission::ResourceExhausted {
                    task: task.clone(),
                    input_node_ids: origins.to_vec(),
                    resource,
                    limit,
                    used,
                    requested,
                });
                Ok(false)
            }
        }
    }

    fn check_record_phase_work(
        &mut self,
        candidate_id: Option<RecoveryCandidateId>,
        task: &RecoveryTask,
        origins: &[u64],
        requested: usize,
    ) -> Result<bool, RecoveryExecutionError> {
        let used = self.record_phase_work_charged;
        let limit = self.policy.record_phase_work_limit;
        let total = used.checked_add(requested).ok_or_else(|| {
            RecoveryExecutionError::InvalidPolicy("record phase work total overflowed".to_owned())
        })?;
        if total <= limit {
            return Ok(true);
        }
        if let Some(candidate_id) = candidate_id {
            self.finish(
                candidate_id,
                RecoveryResult::ResourceExhausted {
                    resource: RecoveryResource::WorkBytes,
                    limit,
                    used,
                    requested,
                },
            )?;
        }
        self.omissions.push(RecoveryOmission::ResourceExhausted {
            task: task.clone(),
            input_node_ids: origins.to_vec(),
            resource: RecoveryResource::WorkBytes,
            limit,
            used,
            requested,
        });
        Ok(false)
    }

    pub(in crate::workbench::recovery_executor) fn check_output(
        &mut self,
        candidate_id: RecoveryCandidateId,
        task: &RecoveryTask,
        origins: &[u64],
        requested: usize,
    ) -> Result<bool, RecoveryExecutionError> {
        let check = self.coordinator.check_output(candidate_id, requested)?;
        self.apply_budget_check(check, task, origins, None)
    }
}
