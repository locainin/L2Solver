//! Shared valid PNG fixture builders

use std::error::Error;

/// Encode a 1x1 8-bit RGB PNG with the given pixel color
pub fn tiny_png_rgb(pixel: [u8; 3]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header()?.write_image_data(&pixel)?;
    Ok(bytes)
}

/// Encode a default 1x1 RGB PNG fixture
pub fn tiny_png() -> Result<Vec<u8>, Box<dyn Error>> {
    tiny_png_rgb([1, 2, 3])
}
