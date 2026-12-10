//! "No signal" picture streamed when the host has no desktop to capture.
//!
//! A dark backdrop matching the session window, a monitor glyph crossed out by an amber slash,
//! and three dots that pulse in turn so the viewer can tell the stream is alive. It carries no
//! text: the host cannot know the viewer's language, so the controller explains it in its own UI.
//!
//! Everything but the dots is painted once per size. The dots change a few times a second, so a
//! static source can report "unchanged" in between and the encoder sends tiny frames or none.

/// How long each dot stays lit.
pub const PULSE_STEP_MS: u64 = 420;
/// Number of dots, and so of animation phases.
pub const PULSE_PHASES: u32 = 3;

const BG: [f32; 3] = [11.0, 14.0, 20.0]; // #0b0e14, the session window backdrop
const GLOW: [f32; 3] = [24.0, 31.0, 43.0]; // centre of the radial glow
const GRID: [f32; 3] = [30.0, 38.0, 52.0];
const SCREEN_FILL: [f32; 3] = [17.0, 22.0, 32.0];
const OUTLINE: [f32; 3] = [100.0, 116.0, 139.0]; // slate-500
const SLASH: [f32; 3] = [245.0, 158.0, 11.0]; // amber-500
const DOT_ON: [f32; 3] = [76.0, 134.0, 245.0]; // accent blue
const DOT_OFF: [f32; 3] = [42.0, 51.0, 66.0];

/// Layout of the picture for one frame size, in pixels.
#[derive(Debug, Clone, Copy)]
struct Layout {
    s: f32,
    cx: f32,
    cy: f32,
}

impl Layout {
    fn new(width: u32, height: u32) -> Self {
        // Designed on a 1080-pixel-high canvas; scale with the shorter side.
        let s = (width.min(height) as f32 / 1080.0).max(0.2);
        Self {
            s,
            cx: width as f32 / 2.0,
            cy: height as f32 / 2.0,
        }
    }

    /// Centre of the monitor's screen rectangle.
    fn screen_centre(&self) -> (f32, f32) {
        (self.cx, self.cy - 46.0 * self.s)
    }

    fn dot_centre(&self, i: u32) -> (f32, f32) {
        let spacing = 30.0 * self.s;
        (
            self.cx + (i as f32 - 1.0) * spacing,
            self.cy + 150.0 * self.s,
        )
    }

    fn dot_radius(&self) -> f32 {
        6.5 * self.s
    }

    /// Pixel box holding all the dots, with a margin for anti-aliasing.
    fn dots_box(&self, width: u32, height: u32) -> (u32, u32, u32, u32) {
        let (x0, y) = self.dot_centre(0);
        let (x1, _) = self.dot_centre(PULSE_PHASES - 1);
        let r = self.dot_radius() + 2.0;
        clamp_box(x0 - r, y - r, x1 + r, y + r, width, height)
    }

    /// Pixel box holding the monitor glyph and slash.
    fn glyph_box(&self, width: u32, height: u32) -> (u32, u32, u32, u32) {
        let (sx, sy) = self.screen_centre();
        let s = self.s;
        clamp_box(
            sx - 170.0 * s,
            sy - 130.0 * s,
            sx + 170.0 * s,
            sy + 150.0 * s,
            width,
            height,
        )
    }
}

fn clamp_box(x0: f32, y0: f32, x1: f32, y1: f32, w: u32, h: u32) -> (u32, u32, u32, u32) {
    let cx = |v: f32| v.floor().clamp(0.0, w as f32) as u32;
    let cy = |v: f32| v.floor().clamp(0.0, h as f32) as u32;
    (cx(x0), cy(y0), cx(x1 + 1.0), cy(y1 + 1.0))
}

/// Which dot is lit after `elapsed_ms` of streaming.
pub fn pulse_phase(elapsed_ms: u64) -> u32 {
    ((elapsed_ms / PULSE_STEP_MS) % u64::from(PULSE_PHASES)) as u32
}

/// Paints the full picture (backdrop, glyph and dots for `phase`) as RGBA8.
pub fn paint(width: u32, height: u32, phase: u32) -> Vec<u8> {
    let mut buf = vec![0u8; width as usize * height as usize * 4];
    let layout = Layout::new(width, height);
    paint_backdrop(&mut buf, width, height, &layout, (0, 0, width, height));
    paint_glyph(&mut buf, width, height, &layout);
    paint_dots(&mut buf, width, height, phase);
    buf
}

/// Repaints only the dots of an already painted frame for a new `phase`.
pub fn paint_dots(buf: &mut [u8], width: u32, height: u32, phase: u32) {
    let layout = Layout::new(width, height);
    let area = layout.dots_box(width, height);
    paint_backdrop(buf, width, height, &layout, area);
    let r = layout.dot_radius();
    for_each_px(buf, width, area, |x, y, px| {
        for i in 0..PULSE_PHASES {
            let (dx, dy) = layout.dot_centre(i);
            let d = ((x - dx).powi(2) + (y - dy).powi(2)).sqrt() - r;
            let colour = if i == phase % PULSE_PHASES {
                DOT_ON
            } else {
                DOT_OFF
            };
            blend(px, colour, coverage(d));
        }
    });
}

fn paint_backdrop(
    buf: &mut [u8],
    width: u32,
    height: u32,
    layout: &Layout,
    area: (u32, u32, u32, u32),
) {
    let (gx, gy) = layout.screen_centre();
    let reach = (width.max(height) as f32) * 0.62;
    let grid = (36.0 * layout.s).max(8.0);
    let dot_r = (1.3 * layout.s).max(0.6);
    for_each_px(buf, width, area, |x, y, px| {
        // Radial glow behind the glyph, eased so it fades without a visible edge.
        let t = (((x - gx).powi(2) + (y - gy).powi(2)).sqrt() / reach).min(1.0);
        let glow = (1.0 - t) * (1.0 - t);
        let mut c = mix(BG, GLOW, glow);
        // Faint dot grid, strongest near the centre.
        let fx = (x / grid).fract() - 0.5;
        let fy = (y / grid).fract() - 0.5;
        let d = (fx * fx + fy * fy).sqrt() * grid - dot_r;
        c = mix(c, GRID, coverage(d) * (0.25 + 0.55 * glow));
        // Ordered dither breaks up banding in the gradient after 8-bit and 4:2:0 encoding.
        let bayer = BAYER4[(y as usize & 3) * 4 + (x as usize & 3)] / 16.0 - 0.47;
        px[0] = (c[0] + bayer).round().clamp(0.0, 255.0) as u8;
        px[1] = (c[1] + bayer).round().clamp(0.0, 255.0) as u8;
        px[2] = (c[2] + bayer).round().clamp(0.0, 255.0) as u8;
        px[3] = 255;
    });
}

fn paint_glyph(buf: &mut [u8], width: u32, height: u32, layout: &Layout) {
    let s = layout.s;
    let (sx, sy) = layout.screen_centre();
    let (half_w, half_h, radius) = (118.0 * s, 74.0 * s, 16.0 * s);
    let stroke = 7.0 * s;
    let neck = ((sx, sy + half_h), (sx, sy + half_h + 34.0 * s));
    let base = (
        (sx - 52.0 * s, sy + half_h + 34.0 * s),
        (sx + 52.0 * s, sy + half_h + 34.0 * s),
    );
    let slash = (
        (sx - 104.0 * s, sy - 104.0 * s),
        (sx + 104.0 * s, sy + 104.0 * s),
    );
    let slash_half = 5.0 * s;
    let gap = 7.0 * s;
    let area = layout.glyph_box(width, height);
    for_each_px(buf, width, area, |x, y, px| {
        let rect = sd_round_rect(x - sx, y - sy, half_w, half_h, radius);
        let to_slash = sd_segment(x, y, slash.0, slash.1);
        // The slash cuts a gap through the monitor's outline so it reads as "crossed out"; the
        // screen fill stays whole, or the gap shows as a lighter halo inside the screen.
        let keep = 1.0 - coverage(to_slash - slash_half - gap);
        blend(px, SCREEN_FILL, coverage(rect));
        blend(px, OUTLINE, coverage(rect.abs() - stroke / 2.0) * keep);
        let stand = sd_segment(x, y, neck.0, neck.1).min(sd_segment(x, y, base.0, base.1));
        blend(px, OUTLINE, coverage(stand - stroke / 2.0) * keep);
        blend(px, SLASH, coverage(to_slash - slash_half));
    });
}

const BAYER4: [f32; 16] = [
    0.0, 8.0, 2.0, 10.0, 12.0, 4.0, 14.0, 6.0, 3.0, 11.0, 1.0, 9.0, 15.0, 7.0, 13.0, 5.0,
];

/// Calls `f(x, y, pixel)` for every pixel centre in `area` (x0, y0, x1, y1; end exclusive).
fn for_each_px(
    buf: &mut [u8],
    width: u32,
    area: (u32, u32, u32, u32),
    mut f: impl FnMut(f32, f32, &mut [u8]),
) {
    let (x0, y0, x1, y1) = area;
    for y in y0..y1 {
        let row = y as usize * width as usize * 4;
        for x in x0..x1 {
            let i = row + x as usize * 4;
            f(x as f32 + 0.5, y as f32 + 0.5, &mut buf[i..i + 4]);
        }
    }
}

/// Anti-aliased coverage of a shape from its signed distance (negative inside).
fn coverage(d: f32) -> f32 {
    (0.5 - d).clamp(0.0, 1.0)
}

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

fn blend(px: &mut [u8], c: [f32; 3], alpha: f32) {
    if alpha <= 0.0 {
        return;
    }
    for k in 0..3 {
        let v = f32::from(px[k]);
        px[k] = (v + (c[k] - v) * alpha).round().clamp(0.0, 255.0) as u8;
    }
}

fn sd_round_rect(px: f32, py: f32, half_w: f32, half_h: f32, r: f32) -> f32 {
    let qx = px.abs() - half_w + r;
    let qy = py.abs() - half_h + r;
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    outside + qx.max(qy).min(0.0) - r
}

fn sd_segment(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let (bax, bay) = (b.0 - a.0, b.1 - a.1);
    let (pax, pay) = (px - a.0, py - a.1);
    let len2 = (bax * bax + bay * bay).max(f32::EPSILON);
    let h = ((pax * bax + pay * bay) / len2).clamp(0.0, 1.0);
    ((pax - bax * h).powi(2) + (pay - bay * h).powi(2)).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn px(buf: &[u8], w: u32, x: u32, y: u32) -> [u8; 3] {
        let i = (y as usize * w as usize + x as usize) * 4;
        [buf[i], buf[i + 1], buf[i + 2]]
    }

    #[test]
    fn corners_are_the_session_backdrop() {
        let (w, h) = (1280, 720);
        let buf = paint(w, h, 0);
        for (x, y) in [(0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)] {
            let c = px(&buf, w, x, y);
            for (got, want) in c.iter().zip(BG) {
                assert!(
                    (f32::from(*got) - want).abs() <= 3.0,
                    "corner {x},{y}: {c:?}"
                );
            }
        }
    }

    #[test]
    fn slash_crosses_the_centre_in_amber() {
        let (w, h) = (1920, 1080);
        let buf = paint(w, h, 0);
        let layout = Layout::new(w, h);
        let (sx, sy) = layout.screen_centre();
        assert_eq!(px(&buf, w, sx as u32, sy as u32), [245, 158, 11]);
    }

    #[test]
    fn only_the_dots_change_between_phases() {
        let (w, h) = (960, 540);
        let a = paint(w, h, 0);
        let mut b = a.clone();
        paint_dots(&mut b, w, h, 1);
        assert_ne!(a, b);
        let (x0, y0, x1, y1) = Layout::new(w, h).dots_box(w, h);
        for y in 0..h {
            for x in 0..w {
                if x >= x0 && x < x1 && y >= y0 && y < y1 {
                    continue;
                }
                assert_eq!(
                    px(&a, w, x, y),
                    px(&b, w, x, y),
                    "changed outside dots at {x},{y}"
                );
            }
        }
        // Repainting phase 1 from scratch gives the same picture.
        assert_eq!(b, paint(w, h, 1));
    }

    #[test]
    fn phases_cycle_through_each_dot() {
        assert_eq!(pulse_phase(0), 0);
        assert_eq!(pulse_phase(PULSE_STEP_MS), 1);
        assert_eq!(pulse_phase(PULSE_STEP_MS * 2), 2);
        assert_eq!(pulse_phase(PULSE_STEP_MS * 3), 0);
    }

    #[test]
    fn tiny_frames_do_not_panic() {
        for (w, h) in [(1, 1), (16, 9), (320, 200)] {
            assert_eq!(paint(w, h, 2).len(), (w * h * 4) as usize);
        }
    }
}
