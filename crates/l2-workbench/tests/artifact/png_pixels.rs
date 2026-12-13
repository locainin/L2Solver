use l2_workbench::artifact::{self, CanonicalPixelLayout, PngPixelDecodeError, PngPixelLimits};
use png::{BitDepth, ColorType};
use std::error::Error;

use super::image_support::{encode_png, structural_png};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn png_pixels_grayscale_palette_sources() -> TestResult {
    let gray = encode_png(
        2,
        1,
        ColorType::Grayscale,
        BitDepth::One,
        &[0b0100_0000],
        None,
        None,
    )?;
    let d = artifact::decode_png_pixels(&gray, PngPixelLimits::default())?;
    assert_eq!(
        (
            d.layout(),
            d.source_color_type(),
            d.source_bit_depth(),
            d.source_color_type_name(),
            d.source_bit_depth_bits(),
            d.width(),
            d.height(),
        ),
        (
            CanonicalPixelLayout::Rgb8,
            ColorType::Grayscale,
            BitDepth::One,
            "grayscale",
            1,
            2,
            1,
        )
    );
    assert_eq!(d.pixel(0, 0).map(|p| p.rgb), Some([0, 0, 0]));
    assert_eq!(d.pixel(1, 0).map(|p| p.rgb), Some([255, 255, 255]));
    assert_eq!(d.source_sha256(), l2_workbench::sha256(&gray));

    let pal = encode_png(
        2,
        1,
        ColorType::Indexed,
        BitDepth::Two,
        &[0b0001_1000],
        Some(&[10, 20, 30, 40, 50, 60]),
        Some(&[255, 0]),
    )?;
    let d = artifact::decode_png_pixels(&pal, PngPixelLimits::default())?;
    assert_eq!(
        (d.layout(), d.source_color_type(), d.source_bit_depth()),
        (
            CanonicalPixelLayout::Rgba8,
            ColorType::Indexed,
            BitDepth::Two
        )
    );
    assert_eq!(
        d.pixel(0, 0).map(|p| (p.rgb, p.alpha)),
        Some(([10, 20, 30], Some(255)))
    );
    assert_eq!(
        d.pixel(1, 0).map(|p| (p.rgb, p.alpha)),
        Some(([40, 50, 60], Some(0)))
    );
    Ok(())
}

type PixelSourceCase<'a> = (
    ColorType,
    BitDepth,
    &'a [u8],
    CanonicalPixelLayout,
    [u8; 3],
    Option<u8>,
);

#[test]
fn png_pixels_bit_alpha_sources() -> TestResult {
    let cases: &[PixelSourceCase<'_>] = &[
        (
            ColorType::Rgb,
            BitDepth::Sixteen,
            &[0x12, 0x34, 0xab, 0xcd, 0xfe, 0xdc],
            CanonicalPixelLayout::Rgb8,
            [0x12, 0xab, 0xfe],
            None,
        ),
        (
            ColorType::GrayscaleAlpha,
            BitDepth::Eight,
            &[42, 17],
            CanonicalPixelLayout::Rgba8,
            [42, 42, 42],
            Some(17),
        ),
        (
            ColorType::Rgba,
            BitDepth::Eight,
            &[1, 2, 3, 4],
            CanonicalPixelLayout::Rgba8,
            [1, 2, 3],
            Some(4),
        ),
    ];
    for &(color, depth, data, layout, rgb, alpha) in cases {
        let png = encode_png(1, 1, color, depth, data, None, None)?;
        let d = artifact::decode_png_pixels(&png, PngPixelLimits::default())?;
        assert_eq!(d.layout(), layout);
        assert_eq!(d.pixel(0, 0).map(|p| (p.rgb, p.alpha)), Some((rgb, alpha)));
    }
    Ok(())
}

fn limits_with(update: impl FnOnce(&mut PngPixelLimits)) -> PngPixelLimits {
    let mut lim = PngPixelLimits::default();
    update(&mut lim);
    lim
}

type PngBudgetCase<'a> = (&'a [u8], PngPixelLimits, fn(&PngPixelDecodeError) -> bool);

#[test]
fn png_pixels_pixel_byte_budgets() -> TestResult {
    assert!(matches!(
        artifact::decode_png_pixels(b"not a png", PngPixelLimits::default()),
        Err(PngPixelDecodeError::DecodeFailed { .. })
    ));
    let png = encode_png(
        2,
        1,
        ColorType::Rgb,
        BitDepth::Eight,
        &[0, 0, 0, 1, 1, 1],
        None,
        None,
    )?;
    let gray = encode_png(
        2,
        1,
        ColorType::Grayscale,
        BitDepth::Eight,
        &[10, 20],
        None,
        None,
    )?;
    let cases: [PngBudgetCase<'_>; 6] = [
        (&png, limits_with(|l| l.max_width = 1), |e| {
            matches!(e, PngPixelDecodeError::DimensionLimitExceeded { .. })
        }),
        (&png, limits_with(|l| l.max_pixels = 1), |e| {
            matches!(e, PngPixelDecodeError::PixelLimitExceeded { .. })
        }),
        (
            &png,
            limits_with(|l| l.max_input_bytes = png.len() - 1),
            |e| matches!(e, PngPixelDecodeError::InputTooLarge { .. }),
        ),
        (&png, limits_with(|l| l.max_pixel_bytes = 5), |e| {
            matches!(e, PngPixelDecodeError::PixelBufferLimitExceeded { .. })
        }),
        (&gray, limits_with(|l| l.max_work_buffer_bytes = 7), |e| {
            matches!(e, PngPixelDecodeError::WorkBufferLimitExceeded { .. })
        }),
        (&png, limits_with(|l| l.max_pixels = 0), |e| {
            matches!(e, PngPixelDecodeError::InvalidLimits)
        }),
    ];
    for (bytes, lim, check) in cases {
        let err = artifact::decode_png_pixels(bytes, lim)
            .err()
            .ok_or("expected PNG pixel limit error")?;
        assert!(check(&err), "unexpected error: {err:?}");
    }
    Ok(())
}

#[test]
fn png_pixels_without_image_data() -> TestResult {
    for bytes in [
        structural_png(&[])?,
        structural_png(&[(*b"IDAT", &[0_u8, 1, 2])])?,
    ] {
        assert!(matches!(
            artifact::decode_png_pixels(&bytes, PngPixelLimits::default()),
            Err(PngPixelDecodeError::DecodeFailed { .. })
        ));
    }
    Ok(())
}
