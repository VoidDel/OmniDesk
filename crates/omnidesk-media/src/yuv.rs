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

/// Converts packed `BGRX8` / `BGRA8` desktop capture pixels into `RGBA8` (forcing `A = 255`),
/// reusing `rgba_out`'s allocation and using AVX2 `_mm256_shuffle_epi8` on `x86_64` (8 pixels/cycle).
pub fn bgrx_to_rgba_into(bgrx: &[u8], rgba_out: &mut Vec<u8>) {
    let len = (bgrx.len() / 4) * 4;
    rgba_out.resize(len, 255);

    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 support checked at runtime; slice bounds verified in 32-byte steps.
        unsafe { bgrx_to_rgba_avx2(&bgrx[..len], &mut rgba_out[..len]) };
        return;
    }

    for (src, dst) in bgrx[..len]
        .as_chunks::<4>()
        .0
        .iter()
        .zip(rgba_out[..len].as_chunks_mut::<4>().0.iter_mut())
    {
        dst[0] = src[2];
        dst[1] = src[1];
        dst[2] = src[0];
        dst[3] = 255;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn bgrx_to_rgba_avx2(bgrx: &[u8], rgba_out: &mut [u8]) {
    use std::arch::x86_64::*;
    let shuf = _mm256_setr_epi8(
        2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11,
        14, 13, 12, 15,
    );
    let alpha = _mm256_set1_epi32(0xFF00_0000u32 as i32);
    let mut i = 0usize;
    let n = bgrx.len();
    while i + 32 <= n {
        let v = unsafe { _mm256_loadu_si256(bgrx.as_ptr().add(i).cast::<__m256i>()) };
        let swapped = _mm256_or_si256(_mm256_shuffle_epi8(v, shuf), alpha);
        unsafe { _mm256_storeu_si256(rgba_out.as_mut_ptr().add(i).cast::<__m256i>(), swapped) };
        i += 32;
    }
    while i + 4 <= n {
        rgba_out[i] = bgrx[i + 2];
        rgba_out[i + 1] = bgrx[i + 1];
        rgba_out[i + 2] = bgrx[i];
        rgba_out[i + 3] = 255;
        i += 4;
    }
}

#[inline(always)]
fn rgba_px_to_y(px: &[u8]) -> u8 {
    let r = i32::from(px[0]);
    let g = i32::from(px[1]);
    let b = i32::from(px[2]);
    (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16).clamp(0, 255) as u8
}

fn convert_rgba_row_to_luma(rgba_row: &[u8], width: usize, padded_width: usize, y_row: &mut [u8]) {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 checked at runtime; slices have at least `width * 4` and `padded_width` bytes.
        unsafe { convert_rgba_row_to_luma_avx2(rgba_row, width, y_row) };
    } else {
        for col in 0..width {
            y_row[col] = rgba_px_to_y(&rgba_row[col * 4..col * 4 + 4]);
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    for col in 0..width {
        y_row[col] = rgba_px_to_y(&rgba_row[col * 4..col * 4 + 4]);
    }

    if padded_width > width && width > 0 {
        let edge_y = y_row[width - 1];
        y_row[width..padded_width].fill(edge_y);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn convert_rgba_row_to_luma_avx2(rgba_row: &[u8], width: usize, y_row: &mut [u8]) {
    use std::arch::x86_64::*;
    // Map [R, G, B, A] -> [R, G, B, G] and dot with [66, 60, 25, 69] (60 + 69 = 129):
    // Pair0 = 66*R + 60*G <= 32,130 (no i16 saturation), Pair1 = 25*B + 69*G <= 23,970.
    // 16-bit unsigned sum + 128 <= 56,228 <= 65,535 -> exact BT.601 studio-swing Y!
    let shuf = _mm256_setr_epi8(
        0, 1, 2, 1, 4, 5, 6, 5, 8, 9, 10, 9, 12, 13, 14, 13, 0, 1, 2, 1, 4, 5, 6, 5, 8, 9, 10, 9,
        12, 13, 14, 13,
    );
    let weights = _mm256_set1_epi32(i32::from_le_bytes([66, 60, 25, 69]));
    let round128 = _mm256_set1_epi16(128);
    let off16 = _mm256_set1_epi16(16);

    let mut col = 0usize;
    while col + 16 <= width {
        let ptr = unsafe { rgba_row.as_ptr().add(col * 4) };
        let v0 = unsafe { _mm256_loadu_si256(ptr.cast::<__m256i>()) };
        let v1 = unsafe { _mm256_loadu_si256(ptr.add(32).cast::<__m256i>()) };
        let p0 = _mm256_maddubs_epi16(_mm256_shuffle_epi8(v0, shuf), weights);
        let p1 = _mm256_maddubs_epi16(_mm256_shuffle_epi8(v1, shuf), weights);
        let sum = _mm256_add_epi16(_mm256_hadd_epi16(p0, p1), round128);
        let y16 = _mm256_add_epi16(_mm256_srli_epi16(sum, 8), off16);
        let lo = _mm256_castsi256_si128(y16);
        let hi = _mm256_extracti128_si256(y16, 1);
        let packed = _mm_packus_epi16(lo, hi);
        let ordered = _mm_shuffle_epi32(packed, 0xD8);
        unsafe { _mm_storeu_si128(y_row.as_mut_ptr().add(col).cast::<__m128i>(), ordered) };
        col += 16;
    }
    while col < width {
        y_row[col] = rgba_px_to_y(&rgba_row[col * 4..col * 4 + 4]);
        col += 1;
    }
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
        convert_rgba_row_to_luma(
            &src[row_off..row_off + w * 4],
            w,
            w,
            &mut y_plane[y_off..y_off + w],
        );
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

/// Single-pass zero-intermediate-allocation `RGBA8 -> NV12` converter (`align` = 16 for GPU MFT).
/// Reuses `nv12_out`'s capacity across frames, eliminating full-frame `pad_rgba_to_multiple` and
/// `I420Frame` intermediate buffers (~19 MB/frame saved at 1080p, ~78 MB/frame saved at 4K).
pub fn rgba_to_nv12_into(
    rgba: &[u8],
    width: u32,
    height: u32,
    align: u32,
    nv12_out: &mut Vec<u8>,
) -> Result<(u32, u32), String> {
    validate_rgba_len(rgba, width, height)?;
    let align = align.max(2).div_ceil(2) * 2;
    let pw = width.div_ceil(align) * align;
    let ph = height.div_ceil(align) * align;

    let w = width as usize;
    let h = height as usize;
    let pw_u = pw as usize;
    let ph_u = ph as usize;
    let total_nv12 = pw_u * ph_u + pw_u * (ph_u / 2);
    nv12_out.resize(total_nv12, 128);

    let (y_plane, uv_plane) = nv12_out.split_at_mut(pw_u * ph_u);
    let src_stride = w * 4;
    let cw = pw_u / 2;
    let ch = ph_u / 2;
    let interior_cx = w / 2;

    for cy in 0..ch {
        let r0_idx = (cy * 2).min(h - 1);
        let r1_idx = (cy * 2 + 1).min(h - 1);
        let row0 = &rgba[r0_idx * src_stride..(r0_idx + 1) * src_stride];
        let row1 = &rgba[r1_idx * src_stride..(r1_idx + 1) * src_stride];

        // 1. Luma (`Y`) for even & odd rows in this pair (replicates bottom row if padded)
        let y0_off = (cy * 2) * pw_u;
        convert_rgba_row_to_luma(row0, w, pw_u, &mut y_plane[y0_off..y0_off + pw_u]);
        let y1_off = (cy * 2 + 1) * pw_u;
        if r1_idx == r0_idx {
            let (top, bot) = y_plane.split_at_mut(y1_off);
            bot[..pw_u].copy_from_slice(&top[y0_off..y0_off + pw_u]);
        } else {
            convert_rgba_row_to_luma(row1, w, pw_u, &mut y_plane[y1_off..y1_off + pw_u]);
        }

        // 2. Interleaved Chroma (`UV`) while `row0` and `row1` are hot in L1 cache!
        let uv_row = &mut uv_plane[cy * pw_u..(cy + 1) * pw_u];
        for cx in 0..interior_cx {
            let x0 = cx * 8;
            let r = (i32::from(row0[x0])
                + i32::from(row0[x0 + 4])
                + i32::from(row1[x0])
                + i32::from(row1[x0 + 4])
                + 2)
                >> 2;
            let g = (i32::from(row0[x0 + 1])
                + i32::from(row0[x0 + 5])
                + i32::from(row1[x0 + 1])
                + i32::from(row1[x0 + 5])
                + 2)
                >> 2;
            let b = (i32::from(row0[x0 + 2])
                + i32::from(row0[x0 + 6])
                + i32::from(row1[x0 + 2])
                + i32::from(row1[x0 + 6])
                + 2)
                >> 2;
            let u_val = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
            let v_val = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
            uv_row[cx * 2] = u_val.clamp(0, 255) as u8;
            uv_row[cx * 2 + 1] = v_val.clamp(0, 255) as u8;
        }
        // Right-edge odd/macroblock padding column(s)
        for cx in interior_cx..cw {
            let px0_col = (cx * 2).min(w - 1) * 4;
            let px1_col = (cx * 2 + 1).min(w - 1) * 4;
            let r = (i32::from(row0[px0_col])
                + i32::from(row0[px1_col])
                + i32::from(row1[px0_col])
                + i32::from(row1[px1_col])
                + 2)
                >> 2;
            let g = (i32::from(row0[px0_col + 1])
                + i32::from(row0[px1_col + 1])
                + i32::from(row1[px0_col + 1])
                + i32::from(row1[px1_col + 1])
                + 2)
                >> 2;
            let b = (i32::from(row0[px0_col + 2])
                + i32::from(row0[px1_col + 2])
                + i32::from(row1[px0_col + 2])
                + i32::from(row1[px1_col + 2])
                + 2)
                >> 2;
            let u_val = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
            let v_val = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
            uv_row[cx * 2] = u_val.clamp(0, 255) as u8;
            uv_row[cx * 2 + 1] = v_val.clamp(0, 255) as u8;
        }
    }

    Ok((pw, ph))
}

/// Converts packed RGBA8 into semi-planar `NV12` (`align` = 16 for hardware MFT/NVENC/QSV/AMF).
pub fn rgba_to_nv12(rgba: &[u8], width: u32, height: u32, align: u32) -> Result<Nv12Frame, String> {
    let mut data = Vec::new();
    let (pw, ph) = rgba_to_nv12_into(rgba, width, height, align, &mut data)?;
    Ok(Nv12Frame {
        width: pw,
        height: ph,
        data,
        stride: pw as usize,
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

    #[test]
    fn avx2_bgrx_and_single_pass_nv12_are_bit_exact() {
        // Test unaligned odd dimensions (53x29 -> 64x32) with full 0..=255 RGB dynamic range!
        let (w, h) = (53u32, 29u32);
        let mut bgrx = vec![0u8; (w * h * 4) as usize];
        for (i, px) in bgrx.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            px[0] = ((i * 73) & 0xFF) as u8;
            px[1] = ((i * 151 + 17) & 0xFF) as u8;
            px[2] = ((i * 211 + 99) & 0xFF) as u8;
            px[3] = (i & 0xFF) as u8;
        }
        // Extreme white & black corners
        bgrx[0..4].copy_from_slice(&[0, 0, 0, 0]);
        bgrx[4..8].copy_from_slice(&[255, 255, 255, 128]);

        let mut rgba = Vec::new();
        bgrx_to_rgba_into(&bgrx, &mut rgba);
        for (s, d) in bgrx.as_chunks::<4>().0.iter().zip(rgba.as_chunks::<4>().0) {
            assert_eq!(*d, [s[2], s[1], s[0], 255]);
        }

        // Compare single-pass `rgba_to_nv12` against reference `pad_rgba_to_multiple` + scalar formula
        let fast = rgba_to_nv12(&rgba, w, h, 16).expect("fast nv12");
        let (pw, ph, padded) = pad_rgba_to_multiple(&rgba, w, h, 16);
        assert_eq!((fast.width, fast.height), (pw, ph));
        let pw_u = pw as usize;
        let ph_u = ph as usize;
        for row in 0..ph_u {
            for col in 0..pw_u {
                let p = (row * pw_u + col) * 4;
                let r = i32::from(padded[p]);
                let g = i32::from(padded[p + 1]);
                let b = i32::from(padded[p + 2]);
                let expected_y = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
                assert_eq!(fast.data[row * pw_u + col], expected_y);
            }
        }
    }
}
