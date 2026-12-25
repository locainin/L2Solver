//! Format dispatch, metered memory admission, and policy checking for `ArtifactValidator`

use super::{
    classify::{
        classify_der_error, classify_executable_error, classify_png_error, classify_zip_error,
        png_result, zip_result,
    },
    model::{
        ArtifactBoundaryEvidence, ArtifactResourceOmissionReason, ArtifactStructure,
        ArtifactValidationFormat, ArtifactValidationOutcome, ArtifactValidationPolicy,
        ArtifactValidationPolicyError, ArtifactValidator,
    },
};
use crate::{
    artifact::{
        ArtifactError, ArtifactFormat, DerLimits, FileRange, MAX_DER_DEPTH, PNG_SIGNATURE,
        PngError, PngReadError, candidate_executable_format,
        der::{DerMemoryError, parse_der_with_memory},
        inspect::{InspectMemoryError, inspect, inspect_with_memory},
        parse_der,
        png::parse_png_optional_memory,
        signatures::matches_zip_signature,
        zip::{
            EocdSelection, ZipMemoryError, find_zip_eocd_for_slice,
            inspect_zip_at_depth_with_preparsed_eocd,
        },
    },
    job::{MemoryError, MemoryLease},
};

impl ArtifactValidator {
    /// Build a validator with an explicit, checked resource policy
    ///
    /// # Errors
    /// Returns an error when a configured parser limit is invalid
    pub fn new(policy: ArtifactValidationPolicy) -> Result<Self, ArtifactValidationPolicyError> {
        validate_policy(policy)?;
        Ok(Self { policy })
    }

    /// Select a validator from supported leading signatures and validate the input
    ///
    /// Detection uses exact signatures only to select parsers. A match does not
    /// itself count as validation. DER requires [`Self::validate_as`] because it
    /// has no reliable file signature. Candidate order is PNG, executable, ZIP.
    /// The first exact-boundary validation wins; when none succeeds, resource
    /// omission takes precedence over boundary-unproven executable inspection,
    /// which takes precedence over parser rejection
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use l2_workbench::artifact::ArtifactValidator;
    ///
    /// let validator = ArtifactValidator::default();
    /// let result = validator.validate(b"arbitrary source bytes");
    /// # let _ = result;
    /// ```
    #[must_use]
    pub fn validate<'a>(&self, bytes: &'a [u8]) -> ArtifactValidationOutcome<'a> {
        unmetered_outcome(self.validate_internal(bytes, None, None), bytes, None)
    }

    /// Select a validator while admitting parser buffers to the shared lease
    ///
    /// The caller keeps the lease until the returned report and moved data are dropped
    ///
    /// # Errors
    /// Returns a shared-memory admission failure from a metered parser
    pub fn validate_with_memory<'a>(
        &self,
        bytes: &'a [u8],
        memory: &mut MemoryLease,
    ) -> Result<ArtifactValidationOutcome<'a>, MemoryError> {
        self.validate_internal(bytes, None, Some(memory))
    }

    /// Select a validator and consume a caller-shared ZIP expansion budget
    ///
    /// The ZIP parser deducts each member's declared expanded size before extraction.
    /// A zero budget therefore validates the archive directory without expanding members
    #[must_use]
    pub fn validate_with_zip_budget<'a>(
        &self,
        bytes: &'a [u8],
        zip_budget_remaining: &mut usize,
    ) -> ArtifactValidationOutcome<'a> {
        unmetered_outcome(
            self.validate_internal(bytes, Some(zip_budget_remaining), None),
            bytes,
            None,
        )
    }

    /// The caller keeps the lease until every returned report and moved member is dropped
    pub(crate) fn validate_with_zip_budget_and_memory<'a>(
        &self,
        bytes: &'a [u8],
        zip_budget_remaining: &mut usize,
        memory: &mut MemoryLease,
    ) -> Result<ArtifactValidationOutcome<'a>, MemoryError> {
        self.validate_internal(bytes, Some(zip_budget_remaining), Some(memory))
    }

    fn validate_internal<'a>(
        &self,
        bytes: &'a [u8],
        mut zip_budget_remaining: Option<&mut usize>,
        mut memory: Option<&mut MemoryLease>,
    ) -> Result<ArtifactValidationOutcome<'a>, MemoryError> {
        let input_range = complete_range(bytes);
        if bytes.len() > self.policy.max_input_bytes {
            return Ok(omitted_input(
                None,
                input_range,
                bytes.len(),
                self.policy.max_input_bytes,
            ));
        }

        let executable = candidate_executable_format(bytes).map(validation_format);
        let candidates = [
            bytes
                .starts_with(&PNG_SIGNATURE)
                .then_some(ArtifactValidationFormat::Png),
            executable,
            Some(ArtifactValidationFormat::Zip),
        ];
        // Keep the report before its lease so the report drops first on every exit
        let mut first_unproven: Option<(ArtifactValidationOutcome<'a>, Option<MemoryLease>)> = None;
        let mut first_omission = None;
        let mut first_rejection = None;

        for format in candidates.into_iter().flatten() {
            let preparsed_eocd =
                if format == ArtifactValidationFormat::Zip && !matches_zip_signature(bytes) {
                    // A successful earlier candidate wins before ZIP detection needs its tail buffer
                    let selection = find_zip_eocd_for_slice(bytes, memory.as_deref())?;
                    if matches!(selection, EocdSelection::None) {
                        continue;
                    }
                    Some(selection)
                } else {
                    None
                };
            let mut candidate_memory = memory
                .as_deref()
                .map(|lease| lease.try_sibling(0))
                .transpose()?;
            let outcome = self.validate_as_with_operation_budget(
                format,
                bytes,
                zip_budget_remaining.as_deref_mut(),
                candidate_memory.as_mut(),
                preparsed_eocd,
            )?;
            match outcome {
                outcome @ ArtifactValidationOutcome::Validated { .. } => {
                    // The selected report owns its vectors beyond this parser call
                    if let (Some(lease), Some(candidate)) =
                        (memory.as_deref_mut(), candidate_memory.take())
                    {
                        lease.absorb(candidate);
                    }
                    return Ok(outcome);
                }
                outcome @ ArtifactValidationOutcome::BoundaryUnproven { .. } => {
                    if first_unproven.is_none() {
                        first_unproven = Some((outcome, candidate_memory.take()));
                    }
                }
                outcome @ ArtifactValidationOutcome::Omitted { .. } => {
                    if first_omission.is_none() {
                        first_omission = Some(outcome);
                    }
                }
                outcome @ ArtifactValidationOutcome::Rejected { .. } => {
                    if first_rejection.is_none() {
                        first_rejection = Some(outcome);
                    }
                }
                ArtifactValidationOutcome::Unsupported { .. } => {}
            }
        }

        if let Some(outcome) = first_omission {
            return Ok(outcome);
        }
        if let Some((outcome, candidate)) = first_unproven {
            if let (Some(lease), Some(candidate)) = (memory, candidate) {
                lease.absorb(candidate);
            }
            return Ok(outcome);
        }
        Ok(first_rejection.unwrap_or(ArtifactValidationOutcome::Unsupported { input_range }))
    }

    /// Validate the complete input as one explicitly selected format
    ///
    /// This is required for DER and is also available when an upstream format
    /// decision needs an exact parser result without using automatic detection.
    /// PE and ELF success remains boundary-unproven
    #[must_use]
    pub fn validate_as<'a>(
        &self,
        format: ArtifactValidationFormat,
        bytes: &'a [u8],
    ) -> ArtifactValidationOutcome<'a> {
        unmetered_outcome(
            self.validate_as_with_operation_budget(format, bytes, None, None, None),
            bytes,
            Some(format),
        )
    }

    /// Validate one format using a shared lease for supported parser buffers
    ///
    /// The caller keeps the lease until the returned report and moved data are dropped
    ///
    /// # Errors
    /// Returns a shared-memory admission failure from a metered parser
    pub fn validate_as_with_memory<'a>(
        &self,
        format: ArtifactValidationFormat,
        bytes: &'a [u8],
        memory: &mut MemoryLease,
    ) -> Result<ArtifactValidationOutcome<'a>, MemoryError> {
        self.validate_as_with_operation_budget(format, bytes, None, Some(memory), None)
    }

    /// Validate one explicit format while consuming a shared ZIP expansion budget
    ///
    /// The remaining budget is reduced before each member extraction, including failed
    /// checksum and decompression attempts. Non-ZIP formats leave it unchanged
    #[must_use]
    pub fn validate_as_with_zip_budget<'a>(
        &self,
        format: ArtifactValidationFormat,
        bytes: &'a [u8],
        zip_budget_remaining: &mut usize,
    ) -> ArtifactValidationOutcome<'a> {
        unmetered_outcome(
            self.validate_as_with_operation_budget(
                format,
                bytes,
                Some(zip_budget_remaining),
                None,
                None,
            ),
            bytes,
            Some(format),
        )
    }

    fn validate_as_with_operation_budget<'a>(
        &self,
        format: ArtifactValidationFormat,
        bytes: &'a [u8],
        zip_budget_remaining: Option<&mut usize>,
        memory: Option<&mut MemoryLease>,
        preparsed_eocd: Option<EocdSelection>,
    ) -> Result<ArtifactValidationOutcome<'a>, MemoryError> {
        let input_range = complete_range(bytes);
        if bytes.len() > self.policy.max_input_bytes {
            return Ok(omitted_input(
                Some(format),
                input_range,
                bytes.len(),
                self.policy.max_input_bytes,
            ));
        }

        Ok(match format {
            ArtifactValidationFormat::Der => {
                validate_der(bytes, input_range, self.policy.der_limits, memory)?
            }
            ArtifactValidationFormat::Png => {
                match parse_png_optional_memory(bytes, self.policy.png_limits, memory) {
                    Ok(report) => png_result(report),
                    Err(PngReadError::Format(error)) => {
                        classify_png_error(format, input_range, error)
                    }
                    Err(PngReadError::Io(_)) => {
                        classify_png_error(format, input_range, PngError::TruncatedChunk)
                    }
                    Err(PngReadError::Memory(error)) => return Err(error),
                }
            }
            ArtifactValidationFormat::Zip => {
                let result = inspect_zip_at_depth_with_preparsed_eocd(
                    bytes,
                    self.policy.zip_limits,
                    0,
                    zip_budget_remaining,
                    memory,
                    preparsed_eocd,
                );
                match result {
                    Ok(report) => zip_result(format, input_range, self.policy.zip_limits, report),
                    Err(ZipMemoryError::Archive(error)) => {
                        classify_zip_error(format, input_range, error)
                    }
                    Err(ZipMemoryError::Memory(error)) => return Err(error),
                }
            }
            ArtifactValidationFormat::Elf => {
                validate_executable(format, ArtifactFormat::Elf, bytes, input_range, memory)?
            }
            ArtifactValidationFormat::PortableExecutable => validate_executable(
                format,
                ArtifactFormat::PortableExecutable,
                bytes,
                input_range,
                memory,
            )?,
        })
    }
}

fn validate_der<'a>(
    bytes: &'a [u8],
    input_range: FileRange,
    limits: DerLimits,
    memory: Option<&mut MemoryLease>,
) -> Result<ArtifactValidationOutcome<'a>, MemoryError> {
    let format = ArtifactValidationFormat::Der;
    let parsed = if let Some(lease) = memory {
        match parse_der_with_memory(bytes, input_range, limits, lease) {
            Ok(report) => Ok(report),
            Err(DerMemoryError::Format(error)) => Err(error),
            Err(DerMemoryError::Memory(error)) => return Err(error),
        }
    } else {
        parse_der(bytes, input_range, limits)
    };
    Ok(match parsed {
        Ok(report) => ArtifactValidationOutcome::Validated {
            format,
            range: report.boundary_range,
            boundary: ArtifactBoundaryEvidence::DerEncodedLength,
            structure: ArtifactStructure::Der(report),
        },
        Err(error) => classify_der_error(format, input_range, error),
    })
}

fn validate_executable<'src>(
    format: ArtifactValidationFormat,
    expected: ArtifactFormat,
    bytes: &'src [u8],
    input_range: FileRange,
    memory: Option<&mut MemoryLease>,
) -> Result<ArtifactValidationOutcome<'src>, MemoryError> {
    if candidate_executable_format(bytes) != Some(expected) {
        return Ok(ArtifactValidationOutcome::Unsupported { input_range });
    }
    let report = if let Some(lease) = memory {
        match inspect_with_memory(bytes, lease) {
            Ok(report) => Ok(report),
            Err(InspectMemoryError::Format(error)) => Err(error),
            Err(InspectMemoryError::Memory(error)) => return Err(error),
            Err(InspectMemoryError::Allocation) => Err(ArtifactError::AllocationFailure),
        }
    } else {
        inspect(bytes)
    };
    Ok(match report {
        Ok(report) => ArtifactValidationOutcome::BoundaryUnproven {
            format,
            input_range,
            structure: ArtifactStructure::Executable(report),
        },
        Err(error) => classify_executable_error(format, input_range, error),
    })
}

fn unmetered_outcome<'a>(
    result: Result<ArtifactValidationOutcome<'a>, MemoryError>,
    bytes: &'a [u8],
    format: Option<ArtifactValidationFormat>,
) -> ArtifactValidationOutcome<'a> {
    result.unwrap_or_else(|_| ArtifactValidationOutcome::Omitted {
        format,
        input_range: complete_range(bytes),
        reason: ArtifactResourceOmissionReason::AllocationFailure,
    })
}

fn validate_policy(policy: ArtifactValidationPolicy) -> Result<(), ArtifactValidationPolicyError> {
    for (field, valid) in [
        ("input bytes", policy.max_input_bytes > 0),
        ("PNG input bytes", policy.png_limits.max_input_bytes > 0),
        ("PNG chunks", policy.png_limits.max_chunks > 0),
        ("DER object bytes", policy.der_limits.max_object_bytes > 0),
        ("DER depth", policy.der_limits.max_depth <= MAX_DER_DEPTH),
        ("DER nodes", policy.der_limits.max_nodes > 0),
        ("ZIP archive bytes", policy.zip_limits.max_archive_bytes > 0),
        ("ZIP entries", policy.zip_limits.max_entries > 0),
        (
            "ZIP entry expanded bytes",
            policy.zip_limits.max_entry_expanded_bytes > 0,
        ),
    ] {
        if !valid {
            return Err(ArtifactValidationPolicyError::InvalidLimit { field });
        }
    }
    Ok(())
}

const fn validation_format(format: ArtifactFormat) -> ArtifactValidationFormat {
    match format {
        ArtifactFormat::Elf => ArtifactValidationFormat::Elf,
        ArtifactFormat::PortableExecutable => ArtifactValidationFormat::PortableExecutable,
    }
}

const fn complete_range(bytes: &[u8]) -> FileRange {
    FileRange {
        offset: 0,
        length: bytes.len(),
    }
}

const fn omitted_input<'a>(
    format: Option<ArtifactValidationFormat>,
    input_range: FileRange,
    length: usize,
    maximum: usize,
) -> ArtifactValidationOutcome<'a> {
    ArtifactValidationOutcome::Omitted {
        format,
        input_range,
        reason: ArtifactResourceOmissionReason::InputTooLarge { length, maximum },
    }
}
