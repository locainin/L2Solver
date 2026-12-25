//! Admit queue storage while the old and replacement buffers coexist

use super::StreamObject;
use l2_workbench::job::{MemoryBudget, MemoryClass, MemoryLease};
use std::{collections::VecDeque, error::Error};

pub(super) struct StreamQueue {
    pub(super) values: VecDeque<StreamObject>,
    memory: MemoryLease,
}

impl StreamQueue {
    pub(super) fn new(memory: &MemoryBudget) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            values: VecDeque::new(),
            memory: memory.try_reserve(MemoryClass::Executor, 0)?,
        })
    }

    pub(super) fn push(&mut self, object: StreamObject) -> Result<(), Box<dyn Error>> {
        crate::retained_memory::grow_vec_deque(&mut self.values, &mut self.memory, 1)?;
        self.values.push_back(object);
        Ok(())
    }

    pub(super) fn pop_front(&mut self) -> Option<StreamObject> {
        self.values.pop_front()
    }
}
