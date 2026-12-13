use l2_workbench::artifact::{
    self, FixedPointYcbcrCoefficients, FixedPointYcbcrModel, FixedPointYcbcrModelError,
    PixelConnectivity, PixelCoordinate, PixelReachabilityLimits, PngPixelLimits,
    ReachableRgbLimits, RgbColor, RgbReachabilityError,
};
use png::{BitDepth, ColorType};
use std::error::Error;

use super::image_support::encode_png;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn fixed_point_scale_rounding_clamp() -> TestResult {
    let jpeg = FixedPointYcbcrModel::JPEG_BT601_FULL_RANGE;
    assert_eq!(jpeg.convert(128, 128, 128).channels(), [128, 128, 128]);
    assert_eq!(jpeg.convert(0, 0, 0).channels(), [0, 136, 0]);
    assert_eq!(jpeg.convert(255, 255, 255).channels(), [255, 121, 255]);

    let libjpeg = FixedPointYcbcrModel::LIBJPEG_BT601_FULL_RANGE;
    assert_eq!(libjpeg.convert(128, 128, 128).channels(), [128, 128, 128]);
    assert_eq!(
        (
            libjpeg.coefficients(),
            libjpeg.fractional_bits(),
            libjpeg.rounding_bias(),
        ),
        (
            FixedPointYcbcrCoefficients {
                y: 65_536,
                red_cr: 91_881,
                green_cb: -22_554,
                green_cr: -46_802,
                blue_cb: 116_130,
            },
            16,
            32_768,
        )
    );

    let luma_coeffs = FixedPointYcbcrCoefficients {
        y: 1,
        red_cr: 0,
        green_cb: 0,
        green_cr: 0,
        blue_cb: 0,
    };
    let luma = FixedPointYcbcrModel::new(luma_coeffs, 128, 0, 0)?;
    assert_eq!(luma.convert(73, 0, 255).channels(), [73, 73, 73]);
    assert!(matches!(
        FixedPointYcbcrModel::new(luma_coeffs, 128, 32, 0),
        Err(FixedPointYcbcrModelError::FractionalBitsTooLarge { .. })
    ));
    Ok(())
}

#[test]
fn complete_model_generated_rgb_color() -> TestResult {
    let model = FixedPointYcbcrModel::JPEG_BT601_FULL_RANGE;
    let set = artifact::ReachableRgbSet::enumerate(model, ReachableRgbLimits::default())?;
    for y in 0..=u8::MAX {
        for cb in 0..=u8::MAX {
            for cr in 0..=u8::MAX {
                assert!(set.contains(model.convert(y, cb, cr)));
            }
        }
    }
    assert!(set.unique_color_count() > 0 && set.unique_color_count() <= 1 << 24);
    Ok(())
}

#[test]
fn reachability_per_connectivity_changes_components() -> TestResult {
    let model = FixedPointYcbcrModel::JPEG_BT601_FULL_RANGE;
    let set = artifact::ReachableRgbSet::enumerate(model, ReachableRgbLimits::default())?;
    let u = RgbColor::new(0, 0, 1);
    let r = model.convert(100, 128, 128);
    assert!(!set.contains(u));

    let first = decode_rgb(3, 2, &[u, r, r, r, u, r])?;
    let moved = decode_rgb(3, 2, &[r, u, r, u, r, r])?;
    let limits = PixelReachabilityLimits::default();

    let four = artifact::analyze_rgb_reachability(&first, &set, PixelConnectivity::Four, limits)?;
    assert_eq!(
        (
            four.reachable_pixel_count(),
            four.unreachable_pixel_count(),
            four.components().len(),
        ),
        (4, 2, 2)
    );
    for coord in [
        PixelCoordinate { x: 0, y: 0 },
        PixelCoordinate { x: 1, y: 1 },
    ] {
        assert!(four.unreachable_pixels().contains(&coord));
    }

    let eight = artifact::analyze_rgb_reachability(&moved, &set, PixelConnectivity::Eight, limits)?;
    assert_eq!(
        (
            eight.reachable_pixel_count(),
            eight.unreachable_pixel_count(),
            eight.components().len(),
            eight.unreachable_pixels().len(),
        ),
        (4, 2, 1, 2)
    );
    for coord in [
        PixelCoordinate { x: 1, y: 0 },
        PixelCoordinate { x: 0, y: 1 },
    ] {
        assert!(eight.unreachable_pixels().contains(&coord));
    }
    assert!(eight.report_bytes() <= limits.max_report_bytes);
    assert_eq!(
        (eight.source_sha256(), eight.model()),
        (moved.source_sha256(), model)
    );
    Ok(())
}

#[test]
fn reachability_incomplete_enumeration_budget_exhaustion() -> TestResult {
    let model = FixedPointYcbcrModel::JPEG_BT601_FULL_RANGE;
    assert!(matches!(
        artifact::ReachableRgbSet::enumerate(
            model,
            ReachableRgbLimits {
                max_conversion_samples: 1,
                ..ReachableRgbLimits::default()
            }
        ),
        Err(RgbReachabilityError::ConversionBudgetExceeded { .. })
    ));

    let set = artifact::ReachableRgbSet::enumerate(model, ReachableRgbLimits::default())?;
    let unreachable = RgbColor::new(0, 0, 1);
    assert!(!set.contains(unreachable));
    let image = decode_rgb(1, 1, &[unreachable])?;
    assert!(matches!(
        artifact::analyze_rgb_reachability(
            &image,
            &set,
            PixelConnectivity::Four,
            PixelReachabilityLimits {
                max_report_bytes: 1,
                ..PixelReachabilityLimits::default()
            }
        ),
        Err(RgbReachabilityError::ReportBudgetExceeded { .. })
    ));
    Ok(())
}

fn decode_rgb(
    width: u32,
    height: u32,
    colors: &[RgbColor],
) -> Result<artifact::PngPixelImage, Box<dyn Error>> {
    let bytes: Vec<u8> = colors.iter().flat_map(|c| c.channels()).collect();
    let png = encode_png(
        width,
        height,
        ColorType::Rgb,
        BitDepth::Eight,
        &bytes,
        None,
        None,
    )?;
    Ok(artifact::decode_png_pixels(
        &png,
        PngPixelLimits::default(),
    )?)
}
