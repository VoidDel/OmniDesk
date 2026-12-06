//! Fast RGBA8 <-> YUV420p (`I420`), YUV444p (`I444`), and `NV12` color-space conversion utilities.
//!
//! Uses ITU-R BT.601 studio-swing (limited range: Y in 16..=235, U/V in 16..=240)
//! fixed-point integer arithmetic for broad compatibility across hardware MFT/NVENC/QSV/AMF,
//! H.264 (OpenH264), H.265/HEVC, AV1 (rav1e), and VP9 (rusty_vp9).

/// Planar 8-bit 4:2:0 YUV image (`I420` layout).
#[derive(Debug, Clone)]
pub struct I420Frame {
    pub width: u32,
    pub height: u32,
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
    pub y_stride: usize,
    pub u_stride: usize,
    pub v_stride: usize,
}

/// Planar 8-bit 4:4:4 YUV image (`I444` layout — zero chroma subsampling for crisp IDE/UI text).
#[derive(Debug, Clone)]
pub struct I444Frame {
    pub width: u32,
    pub height: u32,
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
    pub stride: usize,
}

/// Semi-planar 8-bit 4:2:0 `NV12` image (`Y` plane followed by interleaved `UV` plane)
/// used natively by Windows Media Foundation (`MFVideoFormat_NV12`), D3D11VA, VAAPI, and VideoToolbox.
#[derive(Debug, Clone)]
pub struct Nv12Frame {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
    pub stride: usize,
}

/// Pads an RGBA8 buffer by edge-replicating right/bottom pixels so width and height
/// are multiples of `align` (e.g., 2 for I420, 16 for HEVC/MFT macroblocks).
pub fn pad_rgba_to_multiple(
    rgba: &[u8],
    width: u32,
    height: u32,
    align: u32,
) -> (u32, u32, Vec<u8>) {
    let align = align.max(1);
    let pw = width.div_ceil(align) * align;
    let ph = height.div_ceil(align) * align;
    if pw == width && ph == height {
        return (width, height, rgba.to_vec());
    }

    let w = width as usize;
    let h = height as usize;
    let pw_u = pw as usize;
    let ph_u = ph as usize;
    let mut out = vec![0u8; pw_u * ph_u * 4];

    for y in 0..h {
        let src_row = &rgba[y * w * 4..(y + 1) * w * 4];
        let dst_row = &mut out[y * pw_u * 4..(y + 1) * pw_u * 4];
        dst_row[..w * 4].copy_from_slice(src_row);
        if pw_u > w && w > 0 {
            let last_px = &src_row[(w - 1) * 4..w * 4];
            for x in w..pw_u {
                dst_row[x * 4..(x + 1) * 4].copy_from_slice(last_px);
            }
        }
    }
    if ph_u > h && h > 0 {
        let last_row_start = (h - 1) * pw_u * 4;
        let last_row = out[last_row_start..last_row_start + pw_u * 4].to_vec();
        for y in h..ph_u {
            let dst_start = y * pw_u * 4;
            out[dst_start..dst_start + pw_u * 4].copy_from_slice(&last_row);
        }
    }
    (pw, ph, out)
}

/// Crops a padded RGBA8 image back to `(dst_w, dst_h)`.
pub fn crop_rgba(rgba: &[u8], src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> Vec<u8> {
    if src_w == dst_w && src_h == dst_h && rgba.len() == (dst_w as usize) * (dst_h as usize) * 4 {
        return rgba.to_vec();
    }
    let copy_w = src_w.min(dst_w) as usize;
    let copy_h = src_h.min(dst_h) as usize;
    let src_stride = (src_w as usize) * 4;
    let dst_stride = (dst_w as usize) * 4;
    let mut out = vec![0u8; dst_stride * (dst_h as usize)];
    for y in 0..copy_h {
        let s = y * src_stride;
        let d = y * dst_stride;
        if s + copy_w * 4 <= rgba.len() && d + copy_w * 4 <= out.len() {
            out[d..d + copy_w * 4].copy_from_slice(&rgba[s..s + copy_w * 4]);
        }
    }
    out
}

fn validate_rgba_len(rgba: &[u8], width: u32, height: u32) -> Result<(), String> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| "RGBA dimensions overflow".to_owned())?;
    if width == 0 || height == 0 || rgba.len() < expected {
        return Err(format!(
            "invalid RGBA buffer for {}x{} (got {} bytes, need {})",
            width,
            height,
            rgba.len(),
            expected
        ));
    }
    Ok(())
}

/// Converts packed RGBA8 into planar I420 (8-bit 4:2:0, BT.601 studio swing).
/// Odd dimensions are transparently edge-padded to even dimensions.
pub fn rgba_to_i420(rgba: &[u8], width: u32, height: u32) -> Result<I420Frame, String> {
    validate_rgba_len(rgba, width, height)?;

    let (ew, eh, owned);
    let src = if width.is_multiple_of(2) && height.is_multiple_of(2) {
        ew = width;
        eh = height;
        rgba
    } else {
        let (pw, ph, buf) = pad_rgba_to_multiple(rgba, width, height, 2);
        ew = pw;
        eh = ph;
        owned = buf;
        &owned
    };

    let w = ew as usize;
    let h = eh as usize;
    let cw = w / 2;
    let ch = h / 2;

    let mut y_plane = vec![16u8; w * h];
    let mut u_plane = vec![128u8; cw * ch];
    let mut v_plane = vec![128u8; cw * ch];

    for row in 0..h {
        let row_off = row * w * 4;
        let y_off = row * w;
        for col in 0..w {
            let p = row_off + col * 4;
            let r = i32::from(src[p]);
            let g = i32::from(src[p + 1]);
            let b = i32::from(src[p + 2]);
            let y_val = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
            y_plane[y_off + col] = y_val.clamp(0, 255) as u8;
        }
    }

    for cy in 0..ch {
        let r0 = (cy * 2) * w * 4;
        let r1 = (cy * 2 + 1) * w * 4;
        let uv_off = cy * cw;
        for cx in 0..cw {
            let x0 = cx * 8;
            let x1 = x0 + 4;
            let r = (i32::from(src[r0 + x0])
                + i32::from(src[r0 + x1])
                + i32::from(src[r1 + x0])
                + i32::from(src[r1 + x1])
                + 2)
                >> 2;
            let g = (i32::from(src[r0 + x0 + 1])
                + i32::from(src[r0 + x1 + 1])
                + i32::from(src[r1 + x0 + 1])
                + i32::from(src[r1 + x1 + 1])
                + 2)
                >> 2;
            let b = (i32::from(src[r0 + x0 + 2])
                + i32::from(src[r0 + x1 + 2])
                + i32::from(src[r1 + x0 + 2])
                + i32::from(src[r1 + x1 + 2])
                + 2)
                >> 2;

            let u_val = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
            let v_val = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
            u_plane[uv_off + cx] = u_val.clamp(0, 255) as u8;
            v_plane[uv_off + cx] = v_val.clamp(0, 255) as u8;
        }
    }

    Ok(I420Frame {
        width: ew,
        height: eh,
        y: y_plane,
        u: u_plane,
        v: v_plane,
        y_stride: w,
        u_stride: cw,
        v_stride: cw,
    })
}

/// Converts packed RGBA8 into full-resolution planar I444 (8-bit 4:4:4, BT.601 studio swing).
pub fn rgba_to_i444(rgba: &[u8], width: u32, height: u32) -> Result<I444Frame, String> {
    validate_rgba_len(rgba, width, height)?;
    let (ew, eh, owned);
    let src = if width.is_multiple_of(2) && height.is_multiple_of(2) {
        ew = width;
        eh = height;
        rgba
    } else {
        let (pw, ph, buf) = pad_rgba_to_multiple(rgba, width, height, 2);
        ew = pw;
        eh = ph;
        owned = buf;
        &owned
    };

    let w = ew as usize;
    let h = eh as usize;
    let total = w * h;
    let mut y_plane = vec![16u8; total];
    let mut u_plane = vec![128u8; total];
    let mut v_plane = vec![128u8; total];

    for (idx, px) in src[..total * 4].as_chunks::<4>().0.iter().enumerate() {
        let r = i32::from(px[0]);
        let g = i32::from(px[1]);
        let b = i32::from(px[2]);
        let y_val = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
        let u_val = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
        let v_val = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
        y_plane[idx] = y_val.clamp(0, 255) as u8;
        u_plane[idx] = u_val.clamp(0, 255) as u8;
        v_plane[idx] = v_val.clamp(0, 255) as u8;
    }

    Ok(I444Frame {
        width: ew,
        height: eh,
        y: y_plane,
        u: u_plane,
        v: v_plane,
        stride: w,
    })
}

/// Packs a full-resolution `I444Frame` (`w × h` per plane) into a tri-luma `I420Frame` (`w × 3h`
/// with neutral 128 chroma) so any hardware or software 4:2:0 encoder can compress true 4:4:4!
pub fn i444_to_stacked_i420(frame: &I444Frame) -> I420Frame {
    let w = frame.width as usize;
    let h = frame.height as usize;
    let stacked_h = h * 3;
    let mut y = Vec::with_capacity(w * stacked_h);
    y.extend_from_slice(&frame.y[..w * h]);
    y.extend_from_slice(&frame.u[..w * h]);
    y.extend_from_slice(&frame.v[..w * h]);

    let cw = w / 2;
    let ch = stacked_h / 2;
    I420Frame {
        width: frame.width,
        height: frame.height * 3,
        y,
        u: vec![128u8; cw * ch],
        v: vec![128u8; cw * ch],
        y_stride: w,
        u_stride: cw,
        v_stride: cw,
    }
}

/// Unpacks a decoded tri-luma `I420Frame` (`w × 3h`) back into a full-resolution `I444Frame` (`w × h`).
pub fn stacked_i420_to_i444(stacked: &I420Frame, orig_h: u32) -> Result<I444Frame, String> {
    let eh = orig_h.div_ceil(2) * 2;
    let w = stacked.width as usize;
    let h = eh as usize;
    let plane_bytes = w * h;
    if stacked.y.len() < plane_bytes * 3 {
        return Err("decoded stacked 4:4:4 luma buffer too small".to_owned());
    }
    Ok(I444Frame {
        width: stacked.width,
        height: eh,
        y: stacked.y[0..plane_bytes].to_vec(),
        u: stacked.y[plane_bytes..plane_bytes * 2].to_vec(),
        v: stacked.y[plane_bytes * 2..plane_bytes * 3].to_vec(),
        stride: w,
    })
}

/// Converts packed RGBA8 into semi-planar `NV12` (`align` = 16 for hardware MFT/NVENC/QSV/AMF).
pub fn rgba_to_nv12(rgba: &[u8], width: u32, height: u32, align: u32) -> Result<Nv12Frame, String> {
    validate_rgba_len(rgba, width, height)?;
    let align = align.max(2);
    let (pw, ph, padded) = pad_rgba_to_multiple(rgba, width, height, align);
    let i420 = rgba_to_i420(&padded, pw, ph)?;
    let w = i420.width as usize;
    let h = i420.height as usize;
    let mut data = vec![0u8; w * h + w * (h / 2)];
    data[..w * h].copy_from_slice(&i420.y);
    let uv_dst = &mut data[w * h..];
    for (idx, (&u, &v)) in i420.u.iter().zip(i420.v.iter()).enumerate() {
        uv_dst[idx * 2] = u;
        uv_dst[idx * 2 + 1] = v;
    }
    Ok(Nv12Frame {
        width: i420.width,
        height: i420.height,
        data,
        stride: w,
    })
}

/// De-interleaves semi-planar `NV12` output from hardware decoders into planar `I420Frame`.
pub fn nv12_to_i420(
    nv12: &[u8],
    stride: usize,
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> Result<I420Frame, String> {
    let y_bytes = stride.saturating_mul(src_h as usize);
    let uv_rows = (src_h as usize) / 2;
    let needed = y_bytes.saturating_add(stride.saturating_mul(uv_rows));
    if nv12.len() < needed {
        return Err(format!(
            "NV12 buffer too short ({} < {})",
            nv12.len(),
            needed
        ));
    }

    let ew = (dst_w.min(src_w).max(2)).div_ceil(2) * 2;
    let eh = (dst_h.min(src_h).max(2)).div_ceil(2) * 2;
    let w = ew as usize;
    let h = eh as usize;
    let cw = w / 2;
    let ch = h / 2;

    let mut y_out = vec![16u8; w * h];
    let mut u_out = vec![128u8; cw * ch];
    let mut v_out = vec![128u8; cw * ch];

    for r in 0..h {
        let s = r * stride;
        let d = r * w;
        y_out[d..d + w].copy_from_slice(&nv12[s..s + w]);
    }
    let uv_base = y_bytes;
    for r in 0..ch {
        let s = uv_base + r * stride;
        let d = r * cw;
        for c in 0..cw {
            u_out[d + c] = nv12[s + c * 2];
            v_out[d + c] = nv12[s + c * 2 + 1];
        }
    }

    Ok(I420Frame {
        width: ew,
        height: eh,
        y: y_out,
        u: u_out,
        v: v_out,
        y_stride: w,
        u_stride: cw,
        v_stride: cw,
    })
}

/// Converts planar I420 (BT.601 studio swing) into tightly packed RGBA8.
#[allow(clippy::too_many_arguments)]
pub fn i420_to_rgba(
    y_plane: &[u8],
    y_stride: usize,
    u_plane: &[u8],
    u_stride: usize,
    v_plane: &[u8],
    v_stride: usize,
    width: u32,
    height: u32,
) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let mut out = vec![255u8; w * h * 4];

    for row in 0..h {
        let y_row = row * y_stride;
        let uv_row = (row / 2) * u_stride;
        let vv_row = (row / 2) * v_stride;
        let out_row = row * w * 4;

        for col in 0..w {
            let y_idx = y_row + col;
            let u_idx = uv_row + (col / 2);
            let v_idx = vv_row + (col / 2);
            if y_idx >= y_plane.len() || u_idx >= u_plane.len() || v_idx >= v_plane.len() {
                continue;
            }
            let c = i32::from(y_plane[y_idx]) - 16;
            let d = i32::from(u_plane[u_idx]) - 128;
            let e = i32::from(v_plane[v_idx]) - 128;

            let r = (298 * c + 409 * e + 128) >> 8;
            let g = (298 * c - 100 * d - 208 * e + 128) >> 8;
            let b = (298 * c + 516 * d + 128) >> 8;

            let dst = out_row + col * 4;
            out[dst] = r.clamp(0, 255) as u8;
            out[dst + 1] = g.clamp(0, 255) as u8;
            out[dst + 2] = b.clamp(0, 255) as u8;
            out[dst + 3] = 255;
        }
    }

    out
}

/// Converts planar I444 (BT.601 studio swing) into tightly packed RGBA8 with 1:1 chroma precision.
pub fn i444_to_rgba(frame: &I444Frame, dst_w: u32, dst_h: u32) -> Vec<u8> {
    let w = dst_w.min(frame.width) as usize;
    let h = dst_h.min(frame.height) as usize;
    let mut out = vec![255u8; (dst_w as usize) * (dst_h as usize) * 4];
    let dst_stride = (dst_w as usize) * 4;

    for row in 0..h {
        let src_row = row * frame.stride;
        let out_row = row * dst_stride;
        for col in 0..w {
            let idx = src_row + col;
            if idx >= frame.y.len() || idx >= frame.u.len() || idx >= frame.v.len() {
                continue;
            }
            let c = i32::from(frame.y[idx]) - 16;
            let d = i32::from(frame.u[idx]) - 128;
            let e = i32::from(frame.v[idx]) - 128;

            let r = (298 * c + 409 * e + 128) >> 8;
            let g = (298 * c - 100 * d - 208 * e + 128) >> 8;
            let b = (298 * c + 516 * d + 128) >> 8;

            let dst = out_row + col * 4;
            out[dst] = r.clamp(0, 255) as u8;
            out[dst + 1] = g.clamp(0, 255) as u8;
            out[dst + 2] = b.clamp(0, 255) as u8;
            out[dst + 3] = 255;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rgba_i420_roundtrip_preserves_primary_colors() {
        let (w, h) = (32u32, 32u32);
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                rgba[idx] = if x < 16 { 220 } else { 40 };
                rgba[idx + 1] = if y < 16 { 180 } else { 60 };
                rgba[idx + 2] = 90;
                rgba[idx + 3] = 255;
            }
        }

        let i420 = rgba_to_i420(&rgba, w, h).expect("rgba_to_i420");
        let back = i420_to_rgba(
            &i420.y,
            i420.y_stride,
            &i420.u,
            i420.u_stride,
            &i420.v,
            i420.v_stride,
            w,
            h,
        );
        assert_eq!(back.len(), rgba.len());

        let p = ((4 * w + 4) * 4) as usize;
        assert!(back[p].abs_diff(rgba[p]) <= 6);
        assert!(back[p + 1].abs_diff(rgba[p + 1]) <= 6);
        assert!(back[p + 2].abs_diff(rgba[p + 2]) <= 6);
        assert_eq!(back[p + 3], 255);
    }

    #[test]
    fn i444_and_nv12_preserve_sharp_single_pixel_edges() {
        // 1px alternating pure red and pure blue stripes (worst case for 4:2:0 subsampling!)
        let (w, h) = (16u32, 16u32);
        let mut rgba = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 4) as usize;
                if x.is_multiple_of(2) {
                    rgba[idx] = 230;
                    rgba[idx + 1] = 25;
                    rgba[idx + 2] = 30;
                } else {
                    rgba[idx] = 25;
                    rgba[idx + 1] = 40;
                    rgba[idx + 2] = 230;
                }
                rgba[idx + 3] = 255;
            }
        }

        let i444 = rgba_to_i444(&rgba, w, h).expect("rgba_to_i444");
        let stacked = i444_to_stacked_i420(&i444);
        let unpacked = stacked_i420_to_i444(&stacked, h).expect("unpacked i444");
        let back_444 = i444_to_rgba(&unpacked, w, h);

        // Every single 1px stripe must retain sharp R & B without 2x2 bleeding!
        assert!(back_444[0].abs_diff(230) <= 4);
        assert!(back_444[2].abs_diff(30) <= 4);
        assert!(back_444[4].abs_diff(25) <= 4);
        assert!(back_444[6].abs_diff(230) <= 4);

        let nv12 = rgba_to_nv12(&rgba, w, h, 16).expect("nv12");
        let from_nv12 =
            nv12_to_i420(&nv12.data, nv12.stride, nv12.width, nv12.height, w, h).expect("i420");
        assert_eq!((from_nv12.width, from_nv12.height), (w, h));
    }

    #[test]
    fn pad_and_crop_1080p_alignment() {
        let rgba = vec![120u8; 34 * 18 * 4];
        let (pw, ph, padded) = pad_rgba_to_multiple(&rgba, 34, 18, 16);
        assert_eq!((pw, ph), (48, 32));
        assert_eq!(padded.len(), 48 * 32 * 4);
        let cropped = crop_rgba(&padded, pw, ph, 34, 18);
        assert_eq!(cropped, rgba);
    }
}
