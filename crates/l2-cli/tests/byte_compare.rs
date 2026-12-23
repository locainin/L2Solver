use l2_cli::byte_compare::{
    CompareError, CompareOptions, MAX_BYTE_OFFSET, MAX_REPORTED_SPANS, MAX_SELECTED_BYTES,
    XorStatus, compare,
};

#[test]
fn selected_ranges_offsets_relative_range() -> Result<(), Box<dyn std::error::Error>> {
    let comparison = compare(
        &[0xaa, 0x10, 0x20, 0x30, 0x40],
        &[0xbb, 0x10, 0x21, 0x22, 0x40],
        CompareOptions {
            left_offset: 1,
            right_offset: 1,
            length: Some(4),
            xor_key: None,
        },
    )?;

    assert_eq!(comparison.compared_length, 4);
    assert_eq!(comparison.differing_bytes, 2);
    assert_eq!(comparison.spans.len(), 1);
    let span = comparison.spans.first().ok_or("missing difference span")?;
    assert_eq!(span.offset, 1);
    assert_eq!(span.length, 2);
    assert_eq!(comparison.left_tail_length, 0);
    assert_eq!(comparison.right_tail_length, 0);
    assert!(!comparison.spans_truncated);
    assert!(comparison.xor_verification.is_none());
    Ok(())
}

#[test]
fn unequal_tails_separately_byte_mismatches() -> Result<(), Box<dyn std::error::Error>> {
    let comparison = compare(
        &[1, 2, 3, 4],
        &[1, 2],
        CompareOptions {
            left_offset: 0,
            right_offset: 0,
            length: None,
            xor_key: None,
        },
    )?;

    assert_eq!(comparison.compared_length, 2);
    assert_eq!(comparison.differing_bytes, 0);
    assert_eq!(comparison.left_tail_length, 2);
    assert_eq!(comparison.right_tail_length, 0);
    Ok(())
}

#[test]
fn validates_exact_empty_default_remainder() -> Result<(), Box<dyn std::error::Error>> {
    let empty = compare(
        &[1, 2],
        &[3, 4],
        CompareOptions {
            left_offset: 2,
            right_offset: 2,
            length: None,
            xor_key: None,
        },
    )?;
    assert_eq!(empty.compared_length, 0);

    assert!(matches!(
        compare(
            &[1, 2],
            &[3, 4],
            CompareOptions {
                left_offset: 1,
                right_offset: 1,
                length: Some(2),
                xor_key: None,
            }
        ),
        Err(CompareError::RangeOutOfBounds { .. })
    ));
    assert!(matches!(
        compare(
            &[1, 2],
            &[3, 4],
            CompareOptions {
                left_offset: 3,
                right_offset: 0,
                length: None,
                xor_key: None,
            }
        ),
        Err(CompareError::OffsetOutOfBounds { .. })
    ));
    Ok(())
}

#[test]
fn ranges_offsets_public_api_limits() {
    for length in [0, MAX_SELECTED_BYTES + 1] {
        assert!(matches!(
            compare(
                &[],
                &[],
                CompareOptions {
                    left_offset: 0,
                    right_offset: 0,
                    length: Some(length),
                    xor_key: None,
                }
            ),
            Err(CompareError::InvalidRangeLength { .. })
        ));
    }

    assert!(matches!(
        compare(
            &[0],
            &[0],
            CompareOptions {
                left_offset: MAX_BYTE_OFFSET + 1,
                right_offset: 0,
                length: None,
                xor_key: None,
            }
        ),
        Err(CompareError::OffsetTooLarge { .. })
    ));

    let oversized_packet = vec![0; MAX_SELECTED_BYTES + 1];
    assert!(matches!(
        compare(
            &oversized_packet,
            &[0],
            CompareOptions {
                left_offset: 0,
                right_offset: 0,
                length: None,
                xor_key: None,
            }
        ),
        Err(CompareError::SelectionTooLong { .. })
    ));
}

#[test]
fn verifies_repeating_xor_selected_range() -> Result<(), Box<dyn std::error::Error>> {
    let left = [0xff, 0x10, 0x20, 0x30, 0x40];
    let right = [0x00, 0x00, 0x11, 0x22, 0x33, 0x41];
    let verified = compare(
        &left,
        &right,
        CompareOptions {
            left_offset: 1,
            right_offset: 2,
            length: Some(4),
            xor_key: Some(&[1, 2, 3]),
        },
    )?;
    assert_eq!(verified.xor_verification, Some(XorStatus::Verified));

    let mismatches = compare(
        &left,
        &[0x00, 0x00, 0x10, 0x22, 0x33, 0x42],
        CompareOptions {
            left_offset: 1,
            right_offset: 2,
            length: Some(4),
            xor_key: Some(&[1, 2, 3]),
        },
    )?;
    assert_eq!(
        mismatches.xor_verification,
        Some(XorStatus::Mismatch { differing_bytes: 2 })
    );
    Ok(())
}

#[test]
fn xor_verification_not_empty_ranges() -> Result<(), Box<dyn std::error::Error>> {
    let unequal = compare(
        &[1, 2, 3],
        &[1, 2],
        CompareOptions {
            left_offset: 0,
            right_offset: 0,
            length: None,
            xor_key: Some(&[0]),
        },
    )?;
    assert_eq!(unequal.xor_verification, Some(XorStatus::NotComparable));

    let empty = compare(
        &[1],
        &[2],
        CompareOptions {
            left_offset: 1,
            right_offset: 1,
            length: None,
            xor_key: Some(&[0]),
        },
    )?;
    assert_eq!(empty.xor_verification, Some(XorStatus::NotComparable));
    Ok(())
}

#[test]
fn differences_bounding_contiguous_spans() -> Result<(), Box<dyn std::error::Error>> {
    let mut left = vec![0_u8; MAX_REPORTED_SPANS * 2 + 2];
    let right = vec![1_u8; MAX_REPORTED_SPANS * 2 + 2];
    for value in left.iter_mut().step_by(2) {
        *value = 1;
    }
    let comparison = compare(
        &left,
        &right,
        CompareOptions {
            left_offset: 0,
            right_offset: 0,
            length: None,
            xor_key: None,
        },
    )?;

    assert_eq!(comparison.differing_bytes, MAX_REPORTED_SPANS + 1);
    assert_eq!(comparison.spans.len(), MAX_REPORTED_SPANS);
    assert!(comparison.spans_truncated);
    Ok(())
}

#[test]
fn rejects_empty_overlong_xor_keys() {
    for key in [&[][..], &[0; 257][..]] {
        assert!(matches!(
            compare(
                &[1],
                &[2],
                CompareOptions {
                    left_offset: 0,
                    right_offset: 0,
                    length: None,
                    xor_key: Some(key),
                }
            ),
            Err(CompareError::InvalidXorKeyLength { .. })
        ));
    }
}

#[test]
fn every_short_difference_pattern_has_maximal_spans() -> Result<(), Box<dyn std::error::Error>> {
    for pattern in 0..=u8::MAX {
        let right: [u8; 8] = std::array::from_fn(|i| (pattern >> i) & 1);
        let result = compare(
            &[0; 8],
            &right,
            CompareOptions {
                left_offset: 0,
                right_offset: 0,
                length: None,
                xor_key: None,
            },
        )?;
        // A run begins at each set bit whose predecessor is clear
        let starts = pattern & !(pattern << 1);
        assert_eq!(result.spans.len(), usize::try_from(starts.count_ones())?);
        assert_eq!(
            result.differing_bytes,
            usize::try_from(pattern.count_ones())?
        );
        let mut restored = 0_u8;
        let mut end = 0;
        for span in result.spans {
            assert!(span.length > 0 && span.offset >= end);
            end = span.offset + span.length;
            assert!(end <= 8);
            for bit in span.offset..end {
                restored |= 1 << bit;
            }
        }
        assert_eq!(restored, pattern);
    }
    Ok(())
}

#[test]
fn maximum_offset_can_select_a_full_remainder() -> Result<(), Box<dyn std::error::Error>> {
    let mut left = vec![0; MAX_BYTE_OFFSET];
    left.resize(MAX_BYTE_OFFSET + MAX_SELECTED_BYTES, 7);
    let right = vec![7; MAX_SELECTED_BYTES];
    let result = compare(
        &left,
        &right,
        CompareOptions {
            left_offset: MAX_BYTE_OFFSET,
            right_offset: 0,
            length: None,
            xor_key: None,
        },
    )?;
    assert_eq!(result.compared_length, MAX_SELECTED_BYTES);
    assert_eq!(
        (
            result.differing_bytes,
            result.left_tail_length,
            result.right_tail_length
        ),
        (0, 0, 0)
    );
    assert_eq!(result.spans, []);
    Ok(())
}

#[test]
fn full_span_list_truncates_only_on_another_run() -> Result<(), CompareError> {
    let mut right = [1, 0].repeat(MAX_REPORTED_SPANS);
    let left = vec![0; right.len() + 3];
    for (extra, truncated) in [(0, false), (3, true)] {
        right.resize(2 * MAX_REPORTED_SPANS + extra, 1);
        let result = compare(
            &left,
            &right,
            CompareOptions {
                left_offset: 0,
                right_offset: 0,
                length: None,
                xor_key: None,
            },
        )?;
        assert_eq!(result.spans_truncated, truncated);
        assert_eq!(result.right_tail_length, 0);
        assert_eq!(result.left_tail_length, 3 - extra);
        assert_eq!(result.differing_bytes, MAX_REPORTED_SPANS + extra);
        assert_eq!(result.spans.len(), MAX_REPORTED_SPANS);
        for (index, span) in result.spans.iter().enumerate() {
            assert_eq!((span.offset, span.length), (2 * index, 1));
        }
    }
    Ok(())
}
