//! Linux Wayland session detection and desktop frame capture (`grim -t ppm -` / Netpbm `P6`)
//! for wlroots / Sway / Hyprland. GNOME and KDE go through `portal_capture`.

#[cfg(target_os = "linux")]
use crate::FrameSource;
#[cfg(target_os = "linux")]
use omnidesk_proto::DisplayInfoWire;

/// Returns `true` when the process is running inside a Linux Wayland graphical session.
pub fn is_wayland_session() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var("XDG_SESSION_TYPE").is_ok_and(|t| t.trim().eq_ignore_ascii_case("wayland"))
}

/// Reads the size from a line of `gst-launch-1.0 -v`, such as
/// `...GstPad:sink: caps = video/x-raw, width=(int)1920, height=(int)1080, format=(string)RGBA`.
pub fn raw_video_size(line: &str) -> Option<(u32, u32)> {
    let caps = line.split_once("caps = video/x-raw")?.1;
    let field = |name: &str| -> Option<u32> {
        let rest = caps.split_once(name)?.1;
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok().filter(|n| (1..=16_384).contains(n))
    };
    Some((field(" width=(int)")?, field(" height=(int)")?))
}

/// Whether this process may create a virtual mouse and keyboard in the kernel.
#[cfg(target_os = "linux")]
pub fn uinput_writable() -> bool {
    std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/uinput")
        .is_ok()
}

/// Parses a binary Netpbm `P6` (`RGB888`) image (including `#` header comments) into `RGBA8`.
pub fn parse_ppm_p6_to_rgba(ppm: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    if ppm.len() < 11 || &ppm[0..2] != b"P6" {
        return Err("invalid PPM P6 magic header".to_owned());
    }
    let mut idx = 2usize;

    let next_token = |data: &[u8], pos: &mut usize| -> Option<u32> {
        while *pos < data.len() {
            let b = data[*pos];
            if b == b'#' {
                while *pos < data.len() && data[*pos] != b'\n' {
                    *pos += 1;
                }
            } else if b.is_ascii_whitespace() {
                *pos += 1;
            } else {
                break;
            }
        }
        if *pos >= data.len() {
            return None;
        }
        let start = *pos;
        while *pos < data.len() && data[*pos].is_ascii_digit() {
            *pos += 1;
        }
        std::str::from_utf8(&data[start..*pos]).ok()?.parse().ok()
    };

    let width = next_token(ppm, &mut idx).ok_or_else(|| "missing PPM width".to_owned())?;
    let height = next_token(ppm, &mut idx).ok_or_else(|| "missing PPM height".to_owned())?;
    let maxval = next_token(ppm, &mut idx).ok_or_else(|| "missing PPM maxval".to_owned())?;
    if width == 0 || height == 0 || maxval != 255 {
        return Err(format!(
            "unsupported PPM header {width}x{height} maxval={maxval}"
        ));
    }
    if idx >= ppm.len() || !ppm[idx].is_ascii_whitespace() {
        return Err("missing single whitespace separator before PPM P6 raster".to_owned());
    }
    idx += 1;

    let pixels = (width as usize)
        .checked_mul(height as usize)
        .ok_or_else(|| "PPM dimensions overflow".to_owned())?;
    let rgb_len = pixels
        .checked_mul(3)
        .ok_or_else(|| "PPM byte size overflow".to_owned())?;
    if ppm.len().saturating_sub(idx) < rgb_len {
        return Err("truncated PPM P6 pixel payload".to_owned());
    }

    let rgb = &ppm[idx..idx + rgb_len];
    let mut rgba = vec![255u8; pixels * 4];
    for (s, d) in rgb
        .as_chunks::<3>()
        .0
        .iter()
        .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
    {
        d[0] = s[0];
        d[1] = s[1];
        d[2] = s[2];
        d[3] = 255;
    }
    Ok((width, height, rgba))
}

#[cfg(target_os = "linux")]
pub struct WaylandFrameSource {
    width: u32,
    height: u32,
}

#[cfg(target_os = "linux")]
impl WaylandFrameSource {
    pub fn open() -> Result<Self, String> {
        if !is_wayland_session() {
            return Err("not a Wayland session".to_owned());
        }
        let (width, height, _) = Self::grab_grim_rgba()?;
        tracing::info!(
            width,
            height,
            "Opened Linux Wayland desktop capture via wlr-screencopy (`grim -t ppm -`)"
        );
        Ok(Self { width, height })
    }

    fn grab_grim_rgba() -> Result<(u32, u32, Vec<u8>), String> {
        let out = std::process::Command::new("grim")
            .args(["-t", "ppm", "-"])
            .output()
            .map_err(|e| format!("Wayland `grim` screencopy unavailable: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "grim exited with {}: {}",
                out.status,
                stderr.trim()
            ));
        }
        parse_ppm_p6_to_rgba(&out.stdout)
    }
}

#[cfg(target_os = "linux")]
impl FrameSource for WaylandFrameSource {
    fn displays(&self) -> Vec<DisplayInfoWire> {
        vec![DisplayInfoWire {
            id: 0,
            name: "Wayland Desktop".to_owned(),
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
            scale: 1.0,
            primary: true,
        }]
    }

    fn capture_rgba(&mut self, _display_id: u32) -> Result<(u32, u32, Vec<u8>), String> {
        let (w, h, rgba) = Self::grab_grim_rgba()?;
        self.width = w;
        self.height = h;
        Ok((w, h, rgba))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_video_size_reads_gstreamer_caps() {
        let line = "/GstPipeline:pipeline0/GstFdSink:fdsink0.GstPad:sink: caps = video/x-raw, \
                    width=(int)2560, height=(int)1440, framerate=(fraction)0/1, \
                    max-framerate=(fraction)60/1, format=(string)RGBA";
        assert_eq!(raw_video_size(line), Some((2560, 1440)));
        assert_eq!(raw_video_size("Setting pipeline to PLAYING ..."), None);
        assert_eq!(
            raw_video_size("caps = video/x-raw, width=(int)0, height=(int)1440"),
            None
        );
    }

    #[test]
    fn ppm_p6_parser_handles_comments_and_rgb_pixels() {
        let mut ppm = b"P6\n# Created by grim\n2 1\n255\n".to_vec();
        ppm.extend_from_slice(&[220, 110, 55, 12, 34, 56]);
        let (w, h, rgba) = parse_ppm_p6_to_rgba(&ppm).expect("parse_ppm_p6_to_rgba");
        assert_eq!((w, h), (2, 1));
        assert_eq!(rgba, vec![220, 110, 55, 255, 12, 34, 56, 255]);
    }
}
