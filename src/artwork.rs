use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

const N: usize = 192;
const BAYER: [u8; 16] = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
pub const TINTS: [u32; 4] = [0x7fc7ff, 0xffae6c, 0xb8a2ff, 0xd6adff];

fn threshold(x: usize, y: usize) -> f32 {
    (BAYER[(y & 3) * 4 + (x & 3)] as f32 + 0.5) / 16.0
}

fn rgba(rgb: u32, a: u8) -> Rgba8Pixel {
    Rgba8Pixel {
        r: (rgb >> 16) as u8,
        g: (rgb >> 8) as u8,
        b: rgb as u8,
        a,
    }
}

fn raster(w: usize, h: usize, mut paint: impl FnMut(usize, usize) -> Rgba8Pixel) -> Image {
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(w as u32, h as u32);
    for (i, pixel) in buffer.make_mut_slice().iter_mut().enumerate() {
        *pixel = paint(i % w, i / w);
    }
    Image::from_rgba8(buffer)
}

pub fn badge(index: usize, t: f32, hover: f32) -> Image {
    raster(24, 24, |x, y| {
        let (dx, dy) = (x as f32, y as f32);
        let band =
            0.5 + 0.5 * (dx * 0.26 + dy * 0.18 - t * 2.2 - index as f32 * 1.7 + hover * 3.0).sin();
        let edge = (dx - 11.5).abs().max((dy - 11.5).abs()) / 11.5;
        let alpha = if band * edge * edge * (0.85 + hover * 0.5) > threshold(x, y) {
            153
        } else {
            21
        };
        rgba(TINTS[index], alpha)
    })
}

pub fn stipple(rgb: u32, alpha: u8, w: usize, h: usize, fade: bool) -> Image {
    raster(w, h, |x, y| {
        let density = if fade {
            0.6 * x as f32 / w as f32
        } else {
            0.38
        };
        rgba(rgb, if threshold(x, y) < density { alpha } else { 0 })
    })
}

pub fn dissolve(width: i32, height: i32, progress: f32, exit: bool) -> Image {
    let (w, h) = (
        (width / 5).clamp(12, 270) as usize,
        (height / 5).clamp(8, 174) as usize,
    );
    let density = if exit {
        1.0 - progress * progress
    } else {
        1.0 - 0.9 * (1.0 - progress).powi(2)
    };
    raster(w, h, |x, y| {
        let order = (255.0 * (threshold(x, y) * 0.54 + 0.46 * x as f32 / w as f32)) as u8;
        rgba(
            0x191a1d,
            if (order as f32) < density * 256.0 {
                0
            } else {
                255
            },
        )
    })
}

pub struct Artwork(Vec<(f32, f32, f32, f32)>);

impl Artwork {
    pub fn new() -> Self {
        Self(
            (0..N * N)
                .map(|i| {
                    let (x, y) = (
                        2.0 * (i % N) as f32 / N as f32 - 1.0,
                        2.0 * (i / N) as f32 / N as f32 - 1.0,
                    );
                    let r = x.hypot(y);
                    let a = y.atan2(x);
                    let distance = (y - (0.25 - (x + 0.1).abs())).abs();
                    let tick = if x > -0.36 && x < 0.39 {
                        ((0.115 - distance) * 16.0).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let mark = tick.max((1.0 - (r - 0.67).abs() * 14.0).max(0.0) * 0.86);
                    let threshold = threshold(i % N, i / N);
                    (r, a, mark, threshold)
                })
                .collect(),
        )
    }

    pub fn draw(&self, t: f32, busy: bool, done: f32, reveal: f32) -> Image {
        let mut pixels = SharedPixelBuffer::<Rgba8Pixel>::new(N as u32, N as u32);
        let phase = t * if busy { 1.65 } else { 0.45 };
        for (pixel, &(r, a, mark, threshold)) in pixels.make_mut_slice().iter_mut().zip(&self.0) {
            if r > 0.999 || reveal < threshold * 0.54 + ((a.cos() * r + 1.0) * 0.5) * 0.46 {
                continue;
            }
            let wave = (3.0 * a + phase).sin();
            let shape = (1.0 - (r - 0.54 - 0.1 * wave).abs() * 2.8).max(0.0);
            let mut value = shape * (0.69 + 0.31 * (18.0 * r + 3.5 * wave + phase * 2.0).sin());
            if busy {
                let sweep = 0.5 + 0.5 * (a - 2.6 * t).cos();
                value = value * (0.4 + 0.6 * sweep)
                    + (1.0 - (r - 0.87).abs() * 30.0).max(0.0) * sweep * sweep;
            }
            let pulse = (1.0 - (r - (1.0 - done)).abs() * 12.0).max(0.0);
            value = value * (1.0 - done) + mark * done + pulse * done * (1.0 - done) * 2.0;
            if value > threshold {
                *pixel = Rgba8Pixel {
                    r: 196,
                    g: 242,
                    b: 108,
                    a: 255,
                };
            }
        }
        Image::from_rgba8(pixels)
    }
}
