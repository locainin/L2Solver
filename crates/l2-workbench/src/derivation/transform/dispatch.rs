use super::super::memory::{Admission, Buffer, BufferError};
use super::super::{
    AesGcmTagLayout, CounterByteOrder, CounterWidth, DerivationError, OperandRef, Operation,
    SeedCounterOrder, StepFailure,
};
use super::{bits, bytes, codec, compression, crypto};

pub fn crypto_work_overhead(input_length: usize, operation: &Operation) -> Option<usize> {
    crypto::work_overhead(input_length, operation)
}

pub fn sha256_counter_xor_work(
    input_length: usize,
    seed_length: usize,
    counter_width: CounterWidth,
) -> Option<usize> {
    crypto::sha256_counter_xor_work(input_length, seed_length, counter_width)
}

pub fn validate_sha256_counter_xor_capacity(
    input_length: usize,
    initial_counter: u64,
    counter_width: CounterWidth,
) -> Result<(), StepFailure> {
    crypto::validate_sha256_counter_xor_capacity(input_length, initial_counter, counter_width)
}

/// Result of running a single bounded SHA-256 counter-XOR step in place
pub struct Sha256CounterXorRunOutcome {
    pub work_bytes: usize,
    pub failure: Option<StepFailure>,
}

/// Apply bounded SHA-256 counter-XOR in place with the exact work and limit checks of `run_with_limits`
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors the exact counter-XOR parameters and bounds checked by the derivation engine"
)]
pub fn run_sha256_counter_xor_in_place(
    buffer: &mut [u8],
    seed: &[u8],
    initial_counter: u64,
    counter_width: CounterWidth,
    counter_byte_order: CounterByteOrder,
    seed_order: SeedCounterOrder,
    max_output_bytes: usize,
    max_work_bytes: usize,
) -> Result<Sha256CounterXorRunOutcome, DerivationError> {
    if max_output_bytes == 0 || max_work_bytes == 0 || seed.is_empty() {
        return Err(DerivationError::InvalidLimits);
    }
    let input_length = buffer.len();
    if input_length > max_output_bytes {
        return Err(DerivationError::InputTooLong {
            length: input_length,
            limit: max_output_bytes,
        });
    }
    if input_length > max_work_bytes {
        return Ok(Sha256CounterXorRunOutcome {
            work_bytes: 0,
            failure: Some(StepFailure::WorkBudgetExceeded {
                limit: max_work_bytes,
            }),
        });
    }
    let Some(reserved_work) =
        crypto::sha256_counter_xor_work_overhead(input_length, seed.len(), counter_width)
            .and_then(|overhead| input_length.checked_add(overhead))
    else {
        return Ok(Sha256CounterXorRunOutcome {
            work_bytes: input_length,
            failure: Some(StepFailure::WorkBudgetExceeded {
                limit: max_work_bytes,
            }),
        });
    };
    if reserved_work > max_work_bytes {
        return Ok(Sha256CounterXorRunOutcome {
            work_bytes: input_length,
            failure: Some(StepFailure::WorkBudgetExceeded {
                limit: max_work_bytes,
            }),
        });
    }
    let work_output_limit = max_work_bytes - reserved_work;
    let work_limited_output = work_output_limit < max_output_bytes;
    let output_limit = max_output_bytes.min(work_output_limit);
    if input_length > output_limit {
        return Ok(if work_limited_output {
            Sha256CounterXorRunOutcome {
                work_bytes: input_length,
                failure: Some(StepFailure::WorkBudgetExceeded {
                    limit: max_work_bytes,
                }),
            }
        } else {
            Sha256CounterXorRunOutcome {
                work_bytes: reserved_work,
                failure: Some(StepFailure::OutputLimitExceeded {
                    limit: output_limit,
                }),
            }
        });
    }
    match crypto::sha256_counter_xor_in_place(
        buffer,
        seed,
        initial_counter,
        counter_width,
        counter_byte_order,
        seed_order,
    ) {
        Ok(()) => Ok(Sha256CounterXorRunOutcome {
            work_bytes: reserved_work + input_length,
            failure: None,
        }),
        Err(failure) => Ok(Sha256CounterXorRunOutcome {
            work_bytes: reserved_work,
            failure: Some(failure),
        }),
    }
}

/// Apply the canonical SHA-256 counter-XOR primitive to one bounded byte prefix
pub fn preview_sha256_counter_xor(
    input: &[u8],
    seed: &[u8],
    initial_counter: u64,
    counter_width: CounterWidth,
    counter_byte_order: CounterByteOrder,
    seed_order: SeedCounterOrder,
) -> Result<Vec<u8>, StepFailure> {
    crypto::sha256_counter_xor(
        input,
        seed,
        initial_counter,
        counter_width,
        counter_byte_order,
        seed_order,
        OutputBudget {
            remaining_intermediate: input.len(),
            max_output: input.len(),
            max_intermediate: input.len(),
            max_key_bytes: seed.len(),
        },
    )
}

#[derive(Clone, Copy)]
pub struct OutputBudget {
    pub remaining_intermediate: usize,
    pub max_output: usize,
    pub max_intermediate: usize,
    pub max_key_bytes: usize,
}

pub enum TransformError<E> {
    // Output already decoded before rejection still consumed the work allowance
    Step(StepFailure, usize),
    Admission(E),
}

impl<E> From<StepFailure> for TransformError<E> {
    fn from(error: StepFailure) -> Self {
        Self::Step(error, 0)
    }
}

impl<E> From<BufferError<E>> for TransformError<E> {
    fn from(error: BufferError<E>) -> Self {
        match error {
            BufferError::Allocation => Self::Step(StepFailure::AllocationFailed, 0),
            BufferError::Admission(error) => Self::Admission(error),
        }
    }
}

pub fn apply<A: Admission>(
    input: &[u8],
    operation: &Operation,
    budget: OutputBudget,
    admission: &A,
) -> Result<Buffer<A>, TransformError<A::Error>> {
    let output = dispatch(input, operation, budget, admission)?;
    check_output_size(output.bytes.len(), budget)?;
    Ok(output)
}

fn dispatch<A: Admission>(
    input: &[u8],
    operation: &Operation,
    budget: OutputBudget,
    admission: &A,
) -> Result<Buffer<A>, TransformError<A::Error>> {
    match operation {
        Operation::HexDecode {} => codec::hex_decode(input, budget, admission),
        Operation::HexEncode { case } => {
            untracked(admission, || codec::hex_encode(input, *case, budget))
        }
        Operation::Base64Decode { alphabet, padding } => {
            codec::base64_decode(input, *alphabet, *padding, budget, admission)
        }
        Operation::Base64Encode { alphabet, padding } => untracked(admission, || {
            codec::base64_encode(input, *alphabet, *padding, budget)
        }),
        Operation::XorRepeat { key, offset } => {
            bytes::xor_repeat(input, key, *offset, budget, admission)
        }
        Operation::Sha256CounterXor {
            seed,
            initial_counter: initial,
            counter_width: width,
            counter_byte_order: byte_order,
            seed_order: order,
        } => {
            let counter = (*initial, *width, *byte_order, *order);
            untracked(admission, || {
                counter_xor_with_operand(input, seed, counter, budget)
            })
        }
        Operation::AesGcmDecrypt {
            key,
            nonce,
            associated_data,
            tag_layout,
        } => untracked(admission, || {
            decrypt_with_operands(input, key, nonce, associated_data, *tag_layout, budget)
        }),
        Operation::ScryptDerive {
            salt,
            log_n,
            r,
            p,
            output_length,
        } => untracked(admission, || {
            scrypt_with_operand(input, salt, *log_n, *r, *p, *output_length, budget)
        }),
        Operation::ByteAdd { value } => {
            untracked(admission, || bytes::byte_add(input, *value, budget))
        }
        Operation::RotateBits { count } => {
            untracked(admission, || bytes::rotate_bits(input, *count, budget))
        }
        Operation::Slice { start, length } => {
            bytes::slice(input, *start, *length, budget, admission)
        }
        Operation::Select { indices } => {
            untracked(admission, || bytes::select(input, indices, budget))
        }
        Operation::SelectBits {
            indices,
            bits_per_byte,
        } => untracked(admission, || {
            bits::select_bits(input, indices, *bits_per_byte, budget)
        }),
        Operation::SelectBitRange {
            start_bit,
            bit_count,
            stride_bits,
            phase,
            bits_per_byte,
            remainder,
        } => untracked(admission, || {
            let window = bits::BitWindow::new(*start_bit, *bit_count, *stride_bits, *phase);
            bits::select_bit_range(input, window, *bits_per_byte, *remainder, budget)
        }),
        Operation::Reverse {} => untracked(admission, || bytes::reverse(input, budget)),
        Operation::Permute { indices } => {
            untracked(admission, || bytes::permute(input, indices, budget))
        }
        Operation::GzipDecompress {} => compression::gzip(input, budget, admission),
        Operation::ZlibDecompress {} => compression::zlib(input, budget, admission),
    }
}

fn counter_xor_with_operand(
    input: &[u8],
    seed: &OperandRef,
    counter: (u64, CounterWidth, CounterByteOrder, SeedCounterOrder),
    budget: OutputBudget,
) -> Result<Vec<u8>, StepFailure> {
    let (initial, width, byte_order, seed_order) = counter;
    crypto::sha256_counter_xor(
        input,
        literal_operand(seed)?,
        initial,
        width,
        byte_order,
        seed_order,
        budget,
    )
}

fn decrypt_with_operands(
    input: &[u8],
    key: &OperandRef,
    nonce: &OperandRef,
    associated_data: &OperandRef,
    tag_layout: AesGcmTagLayout,
    budget: OutputBudget,
) -> Result<Vec<u8>, StepFailure> {
    crypto::aes_gcm_decrypt(
        input,
        literal_operand(key)?,
        literal_operand(nonce)?,
        literal_operand(associated_data)?,
        tag_layout,
        budget,
    )
}

fn scrypt_with_operand(
    input: &[u8],
    salt: &OperandRef,
    log_n: u8,
    r: u32,
    p: u32,
    output_length: usize,
    budget: OutputBudget,
) -> Result<Vec<u8>, StepFailure> {
    crypto::scrypt_derive(
        input,
        literal_operand(salt)?,
        log_n,
        r,
        p,
        output_length,
        budget,
    )
}

fn untracked<A: Admission>(
    admission: &A,
    operation: impl FnOnce() -> Result<Vec<u8>, StepFailure>,
) -> Result<Buffer<A>, TransformError<A::Error>> {
    // Refuse operations whose temporary allocations have no admission model
    admission
        .reject_untracked_operation()
        .map_err(TransformError::Admission)?;
    let lease = admission.reserve(0).map_err(TransformError::Admission)?;
    Ok(Buffer::from_untracked(operation()?, lease))
}

fn literal_operand(operand: &OperandRef) -> Result<&[u8], StepFailure> {
    operand
        .as_literal_bytes()
        .ok_or(StepFailure::OperandRequiresCase)
}

pub const fn check_output_size(length: usize, budget: OutputBudget) -> Result<(), StepFailure> {
    if length > budget.max_output {
        return Err(StepFailure::OutputLimitExceeded {
            limit: budget.max_output,
        });
    }
    if length > budget.remaining_intermediate {
        return Err(StepFailure::IntermediateBudgetExceeded {
            limit: budget.max_intermediate,
        });
    }
    Ok(())
}
