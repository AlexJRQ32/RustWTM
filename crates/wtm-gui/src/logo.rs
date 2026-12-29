//! The RustWTM logo, drawn in code so every size is crisp: a green heartbeat
//! trace on a dark gridded tile (an Activity Monitor-style pulse).
//!
//! Used for the window and tray icons; the tests also write the committed
//! `assets/rustwtm.ico` (embedded in the executables and the installer) and
//! `assets/logo.svg`.

const BG_TOP: [f32; 3] = [0.115, 0.118, 0.130];
const BG_BOTTOM: [f32; 3] = [0.028, 0.030, 0.035];
const GRID: [f32; 3] = [0.20, 0.21, 0.235];
const GREEN: [f32; 3] = [0.188, 0.820, 0.345];
const GREEN_BRIGHT: [f32; 3] = [0.36, 0.95, 0.55];

/// Heartbeat trace in unit coordinates (0..1, y down).
const TRACE: [(f32, f32); 7] = [
    (0.07, 0.56),
    (0.33, 0.56),
    (0.43, 0.68),
    (0.52, 0.22),
    (0.61, 0.80),
    (0.67, 0.56),
    (0.93, 0.56),
];
const TRACE_WIDTH: f32 = 0.065;
const GLOW_WIDTH: f32 = 0.16;

/// Grid lines, in unit coordinates.
const GRID_X: [f32; 3] = [0.25, 0.5, 0.75];
const GRID_Y: [f32; 3] = [0.30, 0.50, 0.70];

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [0, 1, 2].map(|i| a[i] + (b[i] - a[i]) * t)
}

/// Coverage of a shape with signed distance `d` (negative inside), with
/// one-pixel anti-aliasing.
fn cover(d: f32, px: f32) -> f32 {
    (0.5 - d / px).clamp(0.0, 1.0)
}

fn rounded_square(x: f32, y: f32, r: f32) -> f32 {
    let qx = (x - 0.5).abs() - (0.5 - r);
    let qy = (y - 0.5).abs() - (0.5 - r);
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    outside + qx.max(qy).min(0.0) - r
}

fn segment(x: f32, y: f32, a: (f32, f32), b: (f32, f32), w: f32) -> f32 {
    let (px, py) = (x - a.0, y - a.1);
    let (bx, by) = (b.0 - a.0, b.1 - a.1);
    let h = ((px * bx + py * by) / (bx * bx + by * by)).clamp(0.0, 1.0);
    ((px - bx * h).powi(2) + (py - by * h).powi(2)).sqrt() - w / 2.0
}

/// Distance from (x, y) to the heartbeat trace, drawn `w` wide.
fn trace_distance(x: f32, y: f32, w: f32) -> f32 {
    TRACE
        .windows(2)
        .map(|pair| segment(x, y, pair[0], pair[1], w))
        .fold(f32::INFINITY, f32::min)
}

/// Premultiplied-free RGBA of the logo at `size` x `size` pixels.
pub fn rgba(size: u32) -> Vec<u8> {
    let px = 1.0 / size as f32;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for row in 0..size {
        for col in 0..size {
            let x = (col as f32 + 0.5) * px;
            let y = (row as f32 + 0.5) * px;

            // Tile.
            let tile = cover(rounded_square(x, y, 0.22), px);
            let mut color = mix(BG_TOP, BG_BOTTOM, y);

            // Faint grid.
            let grid = GRID_X
                .iter()
                .map(|&gx| (x - gx).abs())
                .chain(GRID_Y.iter().map(|&gy| (y - gy).abs()))
                .fold(f32::INFINITY, f32::min)
                - 0.004;
            color = mix(color, GRID, cover(grid, px) * 0.7);

            // Soft glow, then the bright trace on top.
            let glow = trace_distance(x, y, GLOW_WIDTH);
            color = mix(color, GREEN, cover(glow, px) * 0.22);
            let line = trace_distance(x, y, TRACE_WIDTH);
            color = mix(color, GREEN_BRIGHT, cover(line, px));

            out.extend(color.map(|c| (c.clamp(0.0, 1.0) * 255.0).round() as u8));
            out.push((tile * 255.0).round() as u8);
        }
    }
    out
}

/// A Windows `.ico` file holding the logo at the usual sizes (32-bit BMP).
/// Only the asset tests use it; the build embeds the committed file.
#[cfg(test)]
pub fn ico() -> Vec<u8> {
    const SIZES: [u32; 9] = [16, 20, 24, 32, 48, 64, 96, 128, 256];
    let images: Vec<Vec<u8>> = SIZES.iter().map(|&s| bmp(s)).collect();
    let mut out = Vec::new();
    out.extend(0u16.to_le_bytes()); // reserved
    out.extend(1u16.to_le_bytes()); // type: icon
    out.extend((SIZES.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * SIZES.len() as u32;
    for (s, img) in SIZES.iter().zip(&images) {
        let dim = if *s >= 256 { 0 } else { *s as u8 };
        out.extend([dim, dim, 0, 0]);
        out.extend(1u16.to_le_bytes()); // planes
        out.extend(32u16.to_le_bytes()); // bits per pixel
        out.extend((img.len() as u32).to_le_bytes());
        out.extend(offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images {
        out.extend(img);
    }
    out
}

/// One icon image: BITMAPINFOHEADER, bottom-up BGRA pixels, AND mask.
#[cfg(test)]
fn bmp(size: u32) -> Vec<u8> {
    let rgba = rgba(size);
    let mask_row = size.div_ceil(32) * 4;
    let mut out = Vec::new();
    out.extend(40u32.to_le_bytes());
    out.extend((size as i32).to_le_bytes());
    out.extend((size as i32 * 2).to_le_bytes()); // colour + mask
    out.extend(1u16.to_le_bytes());
    out.extend(32u16.to_le_bytes());
    out.extend([0u8; 24]); // no compression, sizes and palette unused
    for row in (0..size).rev() {
        for col in 0..size {
            let i = ((row * size + col) * 4) as usize;
            out.extend([rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
        }
    }
    // Alpha carries the shape; the mask is all zeros.
    out.extend(std::iter::repeat_n(0u8, (mask_row * size) as usize));
    out
}

/// The logo as an SVG document (README, website).
#[cfg(test)]
pub fn svg() -> String {
    let hex = |c: [f32; 3]| {
        format!(
            "#{:02x}{:02x}{:02x}",
            (c[0] * 255.0).round() as u8,
            (c[1] * 255.0).round() as u8,
            (c[2] * 255.0).round() as u8
        )
    };
    let points = TRACE
        .iter()
        .map(|&(x, y)| format!("{:.1},{:.1}", x * 256.0, y * 256.0))
        .collect::<Vec<_>>()
        .join(" ");
    let mut grid = String::new();
    for gx in GRID_X {
        grid.push_str(&format!(
            "  <line x1=\"{:.1}\" y1=\"32\" x2=\"{:.1}\" y2=\"224\"/>\n",
            gx * 256.0,
            gx * 256.0
        ));
    }
    for gy in GRID_Y {
        grid.push_str(&format!(
            "  <line x1=\"32\" y1=\"{:.1}\" x2=\"224\" y2=\"{:.1}\"/>\n",
            gy * 256.0,
            gy * 256.0
        ));
    }
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="{bg_top}"/>
      <stop offset="1" stop-color="{bg_bottom}"/>
    </linearGradient>
  </defs>
  <rect width="256" height="256" rx="56" fill="url(#bg)"/>
  <g stroke="{grid}" stroke-width="1.2">
{lines}  </g>
  <polyline points="{points}" fill="none" stroke="{green}" stroke-width="{w:.1}" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"##,
        bg_top = hex(BG_TOP),
        bg_bottom = hex(BG_BOTTOM),
        grid = hex(GRID),
        lines = grid,
        green = hex(GREEN_BRIGHT),
        w = TRACE_WIDTH * 256.0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(img: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * size + x) * 4) as usize;
        [img[i], img[i + 1], img[i + 2], img[i + 3]]
    }

    #[test]
    fn draws_a_tile_with_a_green_trace() {
        let s = 64;
        let img = rgba(s);
        assert_eq!(img.len(), (s * s * 4) as usize);
        // Corners are transparent, the centre is opaque.
        assert_eq!(pixel(&img, s, 0, 0)[3], 0);
        assert_eq!(pixel(&img, s, 32, 32)[3], 255);
        // The flat run of the trace is green.
        let (x, y) = ((TRACE[0].0 + 0.05) * s as f32, TRACE[0].1 * s as f32);
        let start = pixel(&img, s, x as u32, y as u32);
        assert!(
            start[1] > start[0] && start[1] > start[2],
            "trace not green: {start:?}"
        );
    }

    #[test]
    fn ico_has_every_size() {
        let ico = ico();
        assert_eq!(&ico[0..4], &[0, 0, 1, 0]);
        assert_eq!(u16::from_le_bytes([ico[4], ico[5]]), 9);
        // The 256 px entry is written as size 0.
        assert_eq!(ico[6 + 16 * 8], 0);
        let last_size =
            u32::from_le_bytes(ico[6 + 16 * 8 + 8..6 + 16 * 8 + 12].try_into().unwrap());
        assert_eq!(last_size, 40 + 256 * 256 * 4 + 32 * 256);
    }

    #[test]
    fn executable_embeds_the_product_icon() {
        let path = std::env::current_exe().unwrap();
        let icon = wtm_core::small_icon(&path.to_string_lossy()).expect("executable icon resource");
        assert!(
            icon.rgba
                .as_chunks::<4>()
                .0
                .iter()
                .any(|p| p[3] > 128 && p[1] > 140 && p[0] < 180 && p[2] < 200),
            "trace green missing"
        );
    }

    /// The committed assets must match the code; regenerate them with
    /// `cargo test -p wtm-gui write_assets -- --ignored`.
    #[test]
    fn committed_assets_are_up_to_date() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets");
        assert!(
            std::fs::read(format!("{root}/rustwtm.ico")).unwrap() == ico(),
            "Regenerate the multi-size icon with the write_assets test"
        );
        assert_eq!(
            std::fs::read_to_string(format!("{root}/logo.svg")).unwrap(),
            svg()
        );
    }

    #[test]
    #[ignore = "regenerates the committed assets"]
    fn write_assets() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets");
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(format!("{root}/rustwtm.ico"), ico()).unwrap();
        std::fs::write(format!("{root}/logo.svg"), svg()).unwrap();
    }
}
