use super::{
    encode::{encode_value, select_field, validate_recipe},
    model::{
        ComposedDerivationOutcome, ComposedSearchOutcome, CompositionOutcome, CompositionPart,
        CompositionPartReceipt, CompositionPartStatus, CompositionReceipt, CompositionRecipe,
    },
};
use crate::{
    carrier::model::{
        Ambiguity, CarrierError, MAX_INPUT_BYTES, Observation, OmissionReason, Report, Rule,
    },
    derivation, hypothesis,
};
use std::collections::HashMap;

/// Encode selected, retained observations without inferring missing values
///
/// A partial extraction or unresolved selected part never produces bytes
///
/// # Errors
/// Rejects malformed recipes, ambiguous selectors, incompatible encodings, or overflow
pub fn compose(
    report: &Report,
    recipe: &CompositionRecipe,
) -> Result<CompositionOutcome, CarrierError> {
    validate_recipe(recipe)?;
    let observations = observation_index(report);
    let mut encoded_parts = Vec::with_capacity(recipe.parts.len());
    let mut receipts = Vec::with_capacity(recipe.parts.len());
    let mut encoded_length = 0_usize;
    for (part_index, part) in recipe.parts.iter().enumerate() {
        let (encoded, receipt) = compose_part(report, &observations, part_index, part)?;
        if let Some(bytes) = &encoded {
            encoded_length = encoded_length
                .checked_add(bytes.len())
                .filter(|length| *length <= MAX_INPUT_BYTES)
                .ok_or(CarrierError::RequestLimit)?;
        }
        encoded_parts.push(encoded);
        receipts.push(receipt);
    }
    assemble(report.complete, recipe, receipts, encoded_parts)
}

#[derive(Eq, Hash, PartialEq)]
struct ObservationKey<'a> {
    sample_ids: &'a [u64],
    rule: &'a Rule,
    component_index: Option<usize>,
}

type ObservationIndex<'a> = HashMap<ObservationKey<'a>, Option<&'a Observation>>;

fn observation_index(report: &Report) -> ObservationIndex<'_> {
    let mut index = HashMap::with_capacity(report.observations.len());
    for observation in &report.observations {
        let key = ObservationKey {
            sample_ids: &observation.sample_ids,
            rule: &observation.rule,
            component_index: observation.component_index,
        };
        index
            .entry(key)
            .and_modify(|entry| *entry = None)
            .or_insert(Some(observation));
    }
    index
}

fn compose_part(
    report: &Report,
    observations: &ObservationIndex<'_>,
    part_index: usize,
    part: &CompositionPart,
) -> Result<(Option<Vec<u8>>, CompositionPartReceipt), CarrierError> {
    let observation = find_observation(observations, part)?;
    let Some(observation) = observation else {
        return Ok(missing_part(report, part_index, part));
    };
    if observation.ambiguity == Ambiguity::MultipleCandidates {
        return Ok(ambiguous_part(part_index, observation));
    }
    let Some(value) = observation.value.as_ref() else {
        return Ok(unresolved_part(report, part_index, part, observation));
    };
    let Some((selected, bit_length)) = select_field(value, part.field)? else {
        return Ok(unresolved_part(report, part_index, part, observation));
    };
    let encoded = encode_value(selected, part.encoding)?;
    let receipt = CompositionPartReceipt {
        part_index,
        observation_id: Some(observation.id),
        ranges: observation.ranges.clone(),
        ambiguity: Some(observation.ambiguity),
        status: CompositionPartStatus::Encoded,
        logical_bit_length: bit_length,
        encoded_length: Some(encoded.len()),
        composed_offset: None,
    };
    Ok((Some(encoded), receipt))
}

fn ambiguous_part(
    part_index: usize,
    observation: &Observation,
) -> (Option<Vec<u8>>, CompositionPartReceipt) {
    (
        None,
        CompositionPartReceipt {
            part_index,
            observation_id: Some(observation.id),
            ranges: observation.ranges.clone(),
            ambiguity: Some(observation.ambiguity),
            status: CompositionPartStatus::Ambiguous,
            logical_bit_length: None,
            encoded_length: None,
            composed_offset: None,
        },
    )
}

fn find_observation<'a>(
    observations: &ObservationIndex<'a>,
    part: &CompositionPart,
) -> Result<Option<&'a Observation>, CarrierError> {
    let key = ObservationKey {
        sample_ids: &part.sample_ids,
        rule: &part.rule,
        component_index: part.component_index,
    };
    match observations.get(&key) {
        Some(Some(observation)) => Ok(Some(*observation)),
        Some(None) => Err(CarrierError::AmbiguousCompositionPart),
        None => Ok(None),
    }
}

fn missing_part(
    report: &Report,
    part_index: usize,
    part: &CompositionPart,
) -> (Option<Vec<u8>>, CompositionPartReceipt) {
    let omission = find_omission(report, part);
    (
        None,
        CompositionPartReceipt {
            part_index,
            observation_id: None,
            ranges: Vec::new(),
            ambiguity: None,
            status: CompositionPartStatus::Missing { omission },
            logical_bit_length: None,
            encoded_length: None,
            composed_offset: None,
        },
    )
}

fn unresolved_part(
    report: &Report,
    part_index: usize,
    part: &CompositionPart,
    observation: &Observation,
) -> (Option<Vec<u8>>, CompositionPartReceipt) {
    (
        None,
        CompositionPartReceipt {
            part_index,
            observation_id: Some(observation.id),
            ranges: observation.ranges.clone(),
            ambiguity: Some(observation.ambiguity),
            status: CompositionPartStatus::Unresolved {
                omission: find_omission(report, part),
            },
            logical_bit_length: None,
            encoded_length: None,
            composed_offset: None,
        },
    )
}

fn find_omission(report: &Report, part: &CompositionPart) -> Option<OmissionReason> {
    report
        .omissions
        .iter()
        .find(|omission| {
            omission.rule == part.rule && omission.sample_id == part.sample_ids.first().copied()
        })
        .map(|omission| omission.reason)
}

fn assemble(
    extraction_complete: bool,
    recipe: &CompositionRecipe,
    mut parts: Vec<CompositionPartReceipt>,
    encoded_parts: Vec<Option<Vec<u8>>>,
) -> Result<CompositionOutcome, CarrierError> {
    if parts.len() != encoded_parts.len() {
        return Err(CarrierError::InvalidCompositionRecipe);
    }
    let complete = extraction_complete && encoded_parts.iter().all(Option::is_some);
    let bytes = if complete {
        Some(assemble_bytes(&mut parts, encoded_parts)?)
    } else {
        None
    };
    let output_length = bytes.as_ref().map(Vec::len);
    let output_sha256 = bytes.as_ref().map(|bytes| crate::sha256(bytes));
    Ok(CompositionOutcome {
        receipt: CompositionReceipt {
            recipe: recipe.clone(),
            extraction_complete,
            complete,
            parts,
            output_length,
            output_sha256,
        },
        bytes,
    })
}

fn assemble_bytes(
    receipts: &mut [CompositionPartReceipt],
    parts: Vec<Option<Vec<u8>>>,
) -> Result<Vec<u8>, CarrierError> {
    let mut output = Vec::new();
    for (receipt, part) in receipts.iter_mut().zip(parts) {
        let part = part.ok_or(CarrierError::IncompleteComposition)?;
        if output
            .len()
            .checked_add(part.len())
            .is_none_or(|length| length > MAX_INPUT_BYTES)
        {
            return Err(CarrierError::RequestLimit);
        }
        receipt.composed_offset = Some(output.len());
        output.extend_from_slice(&part);
    }
    Ok(output)
}

/// Search transformation families on a complete composed byte stream
///
/// # Errors
/// Rejects incomplete composition or a search plan rejected by the bounded hypothesis engine
pub fn search_composed(
    composition: &CompositionOutcome,
    plan: &hypothesis::SearchPlan,
) -> Result<ComposedSearchOutcome, CarrierError> {
    let bytes = complete_bytes(composition)?;
    if bytes.len() > hypothesis::MAX_INPUT_BYTES {
        return Err(CarrierError::SearchInputLimit);
    }
    let search = hypothesis::search(bytes, plan).map_err(|_| CarrierError::SearchPlan)?;
    Ok(ComposedSearchOutcome {
        composition: composition.receipt().clone(),
        search,
    })
}

/// Apply a complete caller recipe to a composed byte stream
///
/// # Errors
/// Rejects incomplete composition or a recipe rejected by bounded derivation
pub fn derive_composed(
    composition: &CompositionOutcome,
    recipe: &derivation::Recipe,
) -> Result<ComposedDerivationOutcome, CarrierError> {
    let bytes = complete_bytes(composition)?;
    let derivation = derivation::run(bytes, recipe).map_err(|_| CarrierError::DerivationRecipe)?;
    Ok(ComposedDerivationOutcome {
        composition: composition.receipt().clone(),
        recipe: recipe.clone(),
        derivation,
    })
}

fn complete_bytes(composition: &CompositionOutcome) -> Result<&[u8], CarrierError> {
    if !composition.receipt().complete {
        return Err(CarrierError::IncompleteComposition);
    }
    composition
        .bytes()
        .ok_or(CarrierError::IncompleteComposition)
}
