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
fn px_to_y<const BGRX: bool>(px: &[u8]) -> u8 {
    let (r, g, b) = if BGRX {
        (i32::from(px[2]), i32::from(px[1]), i32::from(px[0]))
    } else {
        (i32::from(px[0]), i32::from(px[1]), i32::from(px[2]))
    };
    (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16).clamp(0, 255) as u8
}

fn convert_row_to_luma<const BGRX: bool>(
    row: &[u8],
    width: usize,
    padded_width: usize,
    y_row: &mut [u8],
) {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 checked at runtime; slices have at least `width * 4` and `padded_width` bytes.
        unsafe { convert_row_to_luma_avx2::<BGRX>(row, width, y_row) };
    } else {
        for col in 0..width {
            y_row[col] = px_to_y::<BGRX>(&row[col * 4..col * 4 + 4]);
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    for col in 0..width {
        y_row[col] = px_to_y::<BGRX>(&row[col * 4..col * 4 + 4]);
    }

    if padded_width > width && width > 0 {
        let edge_y = y_row[width - 1];
        y_row[width..padded_width].fill(edge_y);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn convert_row_to_luma_avx2<const BGRX: bool>(row: &[u8], width: usize, y_row: &mut [u8]) {
    use std::arch::x86_64::*;
    // Map RGBA [R,G,B,A] or BGRX [B,G,R,X] -> [R, G, B, G] and dot with [66, 60, 25, 69] (60 + 69 = 129):
    // Pair0 = 66*R + 60*G <= 32,130 (no i16 saturation), Pair1 = 25*B + 69*G <= 23,970.
    // 16-bit unsigned sum + 128 <= 56,228 <= 65,535 -> exact BT.601 studio-swing Y!
    let shuf = if BGRX {
        _mm256_setr_epi8(
            2, 1, 0, 1, 6, 5, 4, 5, 10, 9, 8, 9, 14, 13, 12, 13, 2, 1, 0, 1, 6, 5, 4, 5, 10, 9, 8,
            9, 14, 13, 12, 13,
        )
    } else {
        _mm256_setr_epi8(
            0, 1, 2, 1, 4, 5, 6, 5, 8, 9, 10, 9, 12, 13, 14, 13, 0, 1, 2, 1, 4, 5, 6, 5, 8, 9, 10,
            9, 12, 13, 14, 13,
        )
    };
    let weights = _mm256_set1_epi32(i32::from_le_bytes([66, 60, 25, 69]));
    let round128 = _mm256_set1_epi16(128);
    let off16 = _mm256_set1_epi16(16);

    let mut col = 0usize;
    while col + 16 <= width {
        let ptr = unsafe { row.as_ptr().add(col * 4) };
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
        y_row[col] = px_to_y::<BGRX>(&row[col * 4..col * 4 + 4]);
        col += 1;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn convert_row_pair_to_nv12_uv_avx2<const BGRX: bool>(
    row0: &[u8],
    row1: &[u8],
    interior_cx: usize,
    uv_row: &mut [u8],
) -> usize {
    use std::arch::x86_64::*;
    // Group 4 pixels per 128-bit lane into [R0,R1, G0,G1, B0,B1, 0,0, R2,R3, G2,G3, B2,B3, 0,0]
    let shuf_uv = if BGRX {
        _mm256_setr_epi8(
            2, 6, 1, 5, 0, 4, -1, -1, 10, 14, 9, 13, 8, 12, -1, -1, 2, 6, 1, 5, 0, 4, -1, -1, 10,
            14, 9, 13, 8, 12, -1, -1,
        )
    } else {
        _mm256_setr_epi8(
            0, 4, 1, 5, 2, 6, -1, -1, 8, 12, 9, 13, 10, 14, -1, -1, 0, 4, 1, 5, 2, 6, -1, -1, 8,
            12, 9, 13, 10, 14, -1, -1,
        )
    };
    let ones = _mm256_set1_epi8(1);
    let round2 = _mm256_set1_epi16(2);
    let word3_one = _mm256_setr_epi16(0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1);
    let weights_u = _mm256_setr_epi16(
        -38, -74, 112, 128, -38, -74, 112, 128, -38, -74, 112, 128, -38, -74, 112, 128,
    );
    let weights_v = _mm256_setr_epi16(
        112, -94, -18, 128, 112, -94, -18, 128, 112, -94, -18, 128, 112, -94, -18, 128,
    );
    let off128 = _mm256_set1_epi32(128);

    let mut cx = 0usize;
    while cx + 4 <= interior_cx {
        let byte_off = cx * 8;
        let v0 = unsafe { _mm256_loadu_si256(row0.as_ptr().add(byte_off).cast::<__m256i>()) };
        let v1 = unsafe { _mm256_loadu_si256(row1.as_ptr().add(byte_off).cast::<__m256i>()) };
        let s0 = _mm256_maddubs_epi16(_mm256_shuffle_epi8(v0, shuf_uv), ones);
        let s1 = _mm256_maddubs_epi16(_mm256_shuffle_epi8(v1, shuf_uv), ones);
        let avg = _mm256_srli_epi16(_mm256_add_epi16(_mm256_add_epi16(s0, s1), round2), 2);
        let rg_b1 = _mm256_or_si256(avg, word3_one);
        let u_pairs = _mm256_madd_epi16(rg_b1, weights_u);
        let v_pairs = _mm256_madd_epi16(rg_b1, weights_v);
        let uv32 = _mm256_add_epi32(
            _mm256_srai_epi32(_mm256_hadd_epi32(u_pairs, v_pairs), 8),
            off128,
        );
        let interleaved = _mm256_shuffle_epi32(uv32, 0xD8);
        let lo = _mm256_castsi256_si128(interleaved);
        let hi = _mm256_extracti128_si256(interleaved, 1);
        let p16 = _mm_packs_epi32(lo, hi);
        let p8 = _mm_packus_epi16(p16, p16);
        unsafe { _mm_storel_epi64(uv_row.as_mut_ptr().add(cx * 2).cast::<__m128i>(), p8) };
        cx += 4;
    }
    cx
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn convert_row_pair_to_i420_uv_avx2<const BGRX: bool>(
    row0: &[u8],
    row1: &[u8],
    interior_cx: usize,
    u_row: &mut [u8],
    v_row: &mut [u8],
) -> usize {
    use std::arch::x86_64::*;
    let shuf_uv = if BGRX {
        _mm256_setr_epi8(
            2, 6, 1, 5, 0, 4, -1, -1, 10, 14, 9, 13, 8, 12, -1, -1, 2, 6, 1, 5, 0, 4, -1, -1, 10,
            14, 9, 13, 8, 12, -1, -1,
        )
    } else {
        _mm256_setr_epi8(
            0, 4, 1, 5, 2, 6, -1, -1, 8, 12, 9, 13, 10, 14, -1, -1, 0, 4, 1, 5, 2, 6, -1, -1, 8,
            12, 9, 13, 10, 14, -1, -1,
        )
    };
    let ones = _mm256_set1_epi8(1);
    let round2 = _mm256_set1_epi16(2);
    let word3_one = _mm256_setr_epi16(0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1);
    let weights_u = _mm256_setr_epi16(
        -38, -74, 112, 128, -38, -74, 112, 128, -38, -74, 112, 128, -38, -74, 112, 128,
    );
    let weights_v = _mm256_setr_epi16(
        112, -94, -18, 128, 112, -94, -18, 128, 112, -94, -18, 128, 112, -94, -18, 128,
    );
    let off128 = _mm256_set1_epi32(128);

    let mut cx = 0usize;
    while cx + 4 <= interior_cx {
        let byte_off = cx * 8;
        let v0 = unsafe { _mm256_loadu_si256(row0.as_ptr().add(byte_off).cast::<__m256i>()) };
        let v1 = unsafe { _mm256_loadu_si256(row1.as_ptr().add(byte_off).cast::<__m256i>()) };
        let s0 = _mm256_maddubs_epi16(_mm256_shuffle_epi8(v0, shuf_uv), ones);
        let s1 = _mm256_maddubs_epi16(_mm256_shuffle_epi8(v1, shuf_uv), ones);
        let avg = _mm256_srli_epi16(_mm256_add_epi16(_mm256_add_epi16(s0, s1), round2), 2);
        let rg_b1 = _mm256_or_si256(avg, word3_one);
        let u_pairs = _mm256_madd_epi16(rg_b1, weights_u);
        let v_pairs = _mm256_madd_epi16(rg_b1, weights_v);
        let uv32 = _mm256_add_epi32(
            _mm256_srai_epi32(_mm256_hadd_epi32(u_pairs, v_pairs), 8),
            off128,
        );
        // lo = [U0, U1, V0, V1], hi = [U2, U3, V2, V3]
        let lo = _mm256_castsi256_si128(uv32);
        let hi = _mm256_extracti128_si256(uv32, 1);
        let p16 = _mm_packs_epi32(lo, hi);
        // Group [U0,U1, U2,U3, V0,V1, V2,V3] via 32-bit dword shuffle 0xD8
        let grouped16 = _mm_shuffle_epi32(p16, 0xD8);
        let p8 = _mm_packus_epi16(grouped16, grouped16);
        unsafe {
            u_row
                .as_mut_ptr()
                .add(cx)
                .cast::<i32>()
                .write_unaligned(_mm_cvtsi128_si32(p8));
            v_row
                .as_mut_ptr()
                .add(cx)
                .cast::<i32>()
                .write_unaligned(_mm_cvtsi128_si32(_mm_srli_si128(p8, 4)));
        }
        cx += 4;
    }
    cx
}

#[allow(clippy::too_many_arguments)]
fn pixels_to_i420_planes<const BGRX: bool>(
    pixels: &[u8],
    width: u32,
    height: u32,
    y_dst: &mut [u8],
    y_stride: usize,
    u_dst: &mut [u8],
    u_stride: usize,
    v_dst: &mut [u8],
    v_stride: usize,
) -> Result<(u32, u32), String> {
    validate_rgba_len(pixels, width, height)?;
    let ew = width.div_ceil(2) * 2;
    let eh = height.div_ceil(2) * 2;
    let src_w = width as usize;
    let src_h = height as usize;
    let src_stride = src_w * 4;
    let w = ew as usize;
    let h = eh as usize;
    let cw = w / 2;
    let ch = h / 2;

    if y_stride < w || y_dst.len() < (h - 1) * y_stride + w {
        return Err("I420 Y plane buffer too small".to_owned());
    }
    if u_stride < cw || u_dst.len() < (ch - 1) * u_stride + cw {
        return Err("I420 U plane buffer too small".to_owned());
    }
    if v_stride < cw || v_dst.len() < (ch - 1) * v_stride + cw {
        return Err("I420 V plane buffer too small".to_owned());
    }

    for row in 0..h {
        let sy = row.min(src_h - 1);
        let src_row = &pixels[sy * src_stride..(sy + 1) * src_stride];
        let y_off = row * y_stride;
        convert_row_to_luma::<BGRX>(src_row, src_w, w, &mut y_dst[y_off..y_off + w]);
    }

    #[cfg(target_arch = "x86_64")]
    let interior_cx = src_w / 2;
    #[cfg(target_arch = "x86_64")]
    let has_avx2 = std::arch::is_x86_feature_detected!("avx2");

    for cy in 0..ch {
        let r0 = (cy * 2).min(src_h - 1) * src_stride;
        let r1 = (cy * 2 + 1).min(src_h - 1) * src_stride;
        let row0 = &pixels[r0..r0 + src_stride];
        let row1 = &pixels[r1..r1 + src_stride];
        let u_row = &mut u_dst[cy * u_stride..cy * u_stride + cw];
        let v_row = &mut v_dst[cy * v_stride..cy * v_stride + cw];

        #[cfg(target_arch = "x86_64")]
        let start_cx = if has_avx2 {
            // SAFETY: AVX2 checked at runtime; interior_cx * 8 <= src_stride and cw >= interior_cx.
            unsafe {
                convert_row_pair_to_i420_uv_avx2::<BGRX>(row0, row1, interior_cx, u_row, v_row)
            }
        } else {
            0
        };
        #[cfg(not(target_arch = "x86_64"))]
        let start_cx = 0usize;

        for cx in start_cx..cw {
            let x0 = (cx * 2).min(src_w - 1) * 4;
            let x1 = (cx * 2 + 1).min(src_w - 1) * 4;
            let (c0_a, c0_b) = (i32::from(row0[x0]), i32::from(row0[x1]));
            let (c1_a, c1_b) = (i32::from(row1[x0]), i32::from(row1[x1]));
            let ch0 = (c0_a + c0_b + c1_a + c1_b + 2) >> 2;
            let g = (i32::from(row0[x0 + 1])
                + i32::from(row0[x1 + 1])
                + i32::from(row1[x0 + 1])
                + i32::from(row1[x1 + 1])
                + 2)
                >> 2;
            let ch2 = (i32::from(row0[x0 + 2])
                + i32::from(row0[x1 + 2])
                + i32::from(row1[x0 + 2])
                + i32::from(row1[x1 + 2])
                + 2)
                >> 2;
            let (r, b) = if BGRX { (ch2, ch0) } else { (ch0, ch2) };
            let u_val = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
            let v_val = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
            u_row[cx] = u_val.clamp(0, 255) as u8;
            v_row[cx] = v_val.clamp(0, 255) as u8;
        }
    }

    Ok((ew, eh))
}

/// Writes planar I420 (`Y`, `U`, `V`) directly into caller-owned plane slices (e.g. `rav1e::Frame`
/// planes) from packed `RGBA8` in a single AVX2 pass with zero intermediate heap allocations.
#[allow(clippy::too_many_arguments)]
pub fn rgba_to_i420_planes(
    rgba: &[u8],
    width: u32,
    height: u32,
    y_dst: &mut [u8],
    y_stride: usize,
    u_dst: &mut [u8],
    u_stride: usize,
    v_dst: &mut [u8],
    v_stride: usize,
) -> Result<(u32, u32), String> {
    pixels_to_i420_planes::<false>(
        rgba, width, height, y_dst, y_stride, u_dst, u_stride, v_dst, v_stride,
    )
}

/// Writes planar I420 (`Y`, `U`, `V`) directly into caller-owned plane slices (e.g. `rav1e::Frame`
/// planes) from packed `BGRX8`/`BGRA8` in a single AVX2 pass with zero intermediate heap allocations.
#[allow(clippy::too_many_arguments)]
pub fn bgrx_to_i420_planes(
    bgrx: &[u8],
    width: u32,
    height: u32,
    y_dst: &mut [u8],
    y_stride: usize,
    u_dst: &mut [u8],
    u_stride: usize,
    v_dst: &mut [u8],
    v_stride: usize,
) -> Result<(u32, u32), String> {
    pixels_to_i420_planes::<true>(
        bgrx, width, height, y_dst, y_stride, u_dst, u_stride, v_dst, v_stride,
    )
}

fn alloc_uninit_zeroed(len: usize) -> Vec<u8> {
    vec![0u8; len]
}

/// Converts packed RGBA8 into planar I420 (8-bit 4:2:0, BT.601 studio swing).
/// Odd dimensions are transparently edge-padded to even dimensions.
pub fn rgba_to_i420(rgba: &[u8], width: u32, height: u32) -> Result<I420Frame, String> {
    validate_rgba_len(rgba, width, height)?;
    let ew = width.div_ceil(2) * 2;
    let eh = height.div_ceil(2) * 2;
    let w = ew as usize;
    let h = eh as usize;
    let cw = w / 2;
    let ch = h / 2;
    let mut y_plane = alloc_uninit_zeroed(w * h);
    let mut u_plane = alloc_uninit_zeroed(cw * ch);
    let mut v_plane = alloc_uninit_zeroed(cw * ch);
    pixels_to_i420_planes::<false>(
        rgba,
        width,
        height,
        &mut y_plane,
        w,
        &mut u_plane,
        cw,
        &mut v_plane,
        cw,
    )?;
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

/// Converts packed `BGRX8`/`BGRA8` directly into planar `I420` (BT.601 studio swing) without an
/// intermediate `BGRX -> RGBA` full-frame pass.
pub fn bgrx_to_i420(bgrx: &[u8], width: u32, height: u32) -> Result<I420Frame, String> {
    validate_rgba_len(bgrx, width, height)?;
    let ew = width.div_ceil(2) * 2;
    let eh = height.div_ceil(2) * 2;
    let w = ew as usize;
    let h = eh as usize;
    let cw = w / 2;
    let ch = h / 2;
    let mut y_plane = alloc_uninit_zeroed(w * h);
    let mut u_plane = alloc_uninit_zeroed(cw * ch);
    let mut v_plane = alloc_uninit_zeroed(cw * ch);
    pixels_to_i420_planes::<true>(
        bgrx,
        width,
        height,
        &mut y_plane,
        w,
        &mut u_plane,
        cw,
        &mut v_plane,
        cw,
    )?;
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

fn pixels_to_nv12_into<const BGRX: bool>(
    pixels: &[u8],
    width: u32,
    height: u32,
    align: u32,
    nv12_out: &mut Vec<u8>,
) -> Result<(u32, u32), String> {
    validate_rgba_len(pixels, width, height)?;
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
    let (r_off, g_off, b_off) = if BGRX { (2, 1, 0) } else { (0, 1, 2) };
    #[cfg(target_arch = "x86_64")]
    let has_avx2 = std::arch::is_x86_feature_detected!("avx2");

    for cy in 0..ch {
        let r0_idx = (cy * 2).min(h - 1);
        let r1_idx = (cy * 2 + 1).min(h - 1);
        let row0 = &pixels[r0_idx * src_stride..(r0_idx + 1) * src_stride];
        let row1 = &pixels[r1_idx * src_stride..(r1_idx + 1) * src_stride];

        // 1. Luma (`Y`) for even & odd rows in this pair (replicates bottom row if padded)
        let y0_off = (cy * 2) * pw_u;
        convert_row_to_luma::<BGRX>(row0, w, pw_u, &mut y_plane[y0_off..y0_off + pw_u]);
        let y1_off = (cy * 2 + 1) * pw_u;
        if r1_idx == r0_idx {
            let (top, bot) = y_plane.split_at_mut(y1_off);
            bot[..pw_u].copy_from_slice(&top[y0_off..y0_off + pw_u]);
        } else {
            convert_row_to_luma::<BGRX>(row1, w, pw_u, &mut y_plane[y1_off..y1_off + pw_u]);
        }

        // 2. Interleaved Chroma (`UV`) while `row0` and `row1` are hot in L1 cache!
        let uv_row = &mut uv_plane[cy * pw_u..(cy + 1) * pw_u];
        #[cfg(target_arch = "x86_64")]
        let start_cx = if has_avx2 {
            // SAFETY: AVX2 checked at runtime; `interior_cx * 8 <= w * 4` and `interior_cx * 2 <= pw_u`.
            unsafe { convert_row_pair_to_nv12_uv_avx2::<BGRX>(row0, row1, interior_cx, uv_row) }
        } else {
            0
        };
        #[cfg(not(target_arch = "x86_64"))]
        let start_cx = 0usize;

        for cx in start_cx..interior_cx {
            let x0 = cx * 8;
            let r = (i32::from(row0[x0 + r_off])
                + i32::from(row0[x0 + 4 + r_off])
                + i32::from(row1[x0 + r_off])
                + i32::from(row1[x0 + 4 + r_off])
                + 2)
                >> 2;
            let g = (i32::from(row0[x0 + g_off])
                + i32::from(row0[x0 + 4 + g_off])
                + i32::from(row1[x0 + g_off])
                + i32::from(row1[x0 + 4 + g_off])
                + 2)
                >> 2;
            let b = (i32::from(row0[x0 + b_off])
                + i32::from(row0[x0 + 4 + b_off])
                + i32::from(row1[x0 + b_off])
                + i32::from(row1[x0 + 4 + b_off])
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
            let r = (i32::from(row0[px0_col + r_off])
                + i32::from(row0[px1_col + r_off])
                + i32::from(row1[px0_col + r_off])
                + i32::from(row1[px1_col + r_off])
                + 2)
                >> 2;
            let g = (i32::from(row0[px0_col + g_off])
                + i32::from(row0[px1_col + g_off])
                + i32::from(row1[px0_col + g_off])
                + i32::from(row1[px1_col + g_off])
                + 2)
                >> 2;
            let b = (i32::from(row0[px0_col + b_off])
                + i32::from(row0[px1_col + b_off])
                + i32::from(row1[px0_col + b_off])
                + i32::from(row1[px1_col + b_off])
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
    pixels_to_nv12_into::<false>(rgba, width, height, align, nv12_out)
}

/// Single-pass zero-intermediate-allocation `BGRX8`/`BGRA8 -> NV12` converter (`align` = 16 for GPU MFT).
/// Directly converts Windows DXGI/GDI `BGRX` buffers into `NV12` in a single memory scan, skipping
/// `bgrx_to_rgba_into` (`8.3 MB` at 1080p / `33.2 MB` at 4K) altogether.
pub fn bgrx_to_nv12_into(
    bgrx: &[u8],
    width: u32,
    height: u32,
    align: u32,
    nv12_out: &mut Vec<u8>,
) -> Result<(u32, u32), String> {
    pixels_to_nv12_into::<true>(bgrx, width, height, align, nv12_out)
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

/// Converts packed `BGRX8`/`BGRA8` into semi-planar `NV12` (`align` = 16).
pub fn bgrx_to_nv12(bgrx: &[u8], width: u32, height: u32, align: u32) -> Result<Nv12Frame, String> {
    let mut data = Vec::new();
    let (pw, ph) = bgrx_to_nv12_into(bgrx, width, height, align, &mut data)?;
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

/// Extracts and crops a semi-planar `NV12` surface (`Y` followed by interleaved `UV` at `stride * src_h`)
/// into a tightly packed `Nv12Frame` (`stride == width`, even dimensions) using sequential row `memcpy`
/// without any CPU UV deinterleaving or pre-zeroing overhead.
pub fn pack_nv12_surface(
    nv12: &[u8],
    stride: usize,
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> Result<Nv12Frame, String> {
    let y_bytes = stride.saturating_mul(src_h as usize);
    let uv_rows = (src_h as usize) / 2;
    let needed = y_bytes.saturating_add(stride.saturating_mul(uv_rows));
    if nv12.len() < needed {
        return Err(format!(
            "NV12 surface buffer too short ({} < {})",
            nv12.len(),
            needed
        ));
    }

    let ew = (dst_w.min(src_w).max(2)).div_ceil(2) * 2;
    let eh = (dst_h.min(src_h).max(2)).div_ceil(2) * 2;
    let w = ew as usize;
    let h = eh as usize;
    if stride < w {
        return Err(format!("NV12 stride ({stride}) smaller than width ({w})"));
    }
    let ch = h / 2;
    let total = w * h + w * ch;
    let mut data = Vec::with_capacity(total);

    if stride == w && (src_h as usize) == h {
        data.extend_from_slice(&nv12[..total]);
    } else {
        for r in 0..h {
            let s = r * stride;
            data.extend_from_slice(&nv12[s..s + w]);
        }
        let uv_base = y_bytes;
        for r in 0..ch {
            let s = uv_base + r * stride;
            data.extend_from_slice(&nv12[s..s + w]);
        }
    }

    Ok(Nv12Frame {
        width: ew,
        height: eh,
        data,
        stride: w,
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

        // Compare single-pass `rgba_to_nv12` AND direct `bgrx_to_nv12` against reference `pad_rgba_to_multiple` + scalar Y & UV formula!
        let fast = rgba_to_nv12(&rgba, w, h, 16).expect("fast nv12");
        let direct_bgrx = bgrx_to_nv12(&bgrx, w, h, 16).expect("direct bgrx nv12");
        assert_eq!(
            fast.data, direct_bgrx.data,
            "bgrx_to_nv12 must be bit-exact with bgrx->rgba->nv12"
        );

        let i420_from_rgba = rgba_to_i420(&rgba, w, h).expect("rgba_to_i420");
        let i420_from_bgrx = bgrx_to_i420(&bgrx, w, h).expect("bgrx_to_i420");
        assert_eq!(i420_from_rgba.y, i420_from_bgrx.y);
        assert_eq!(i420_from_rgba.u, i420_from_bgrx.u);
        assert_eq!(i420_from_rgba.v, i420_from_bgrx.v);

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
        let uv_base = pw_u * ph_u;
        for cy in 0..(ph_u / 2) {
            for cx in 0..(pw_u / 2) {
                let p00 = ((cy * 2) * pw_u + cx * 2) * 4;
                let p01 = p00 + 4;
                let p10 = ((cy * 2 + 1) * pw_u + cx * 2) * 4;
                let p11 = p10 + 4;
                let r = (i32::from(padded[p00])
                    + i32::from(padded[p01])
                    + i32::from(padded[p10])
                    + i32::from(padded[p11])
                    + 2)
                    >> 2;
                let g = (i32::from(padded[p00 + 1])
                    + i32::from(padded[p01 + 1])
                    + i32::from(padded[p10 + 1])
                    + i32::from(padded[p11 + 1])
                    + 2)
                    >> 2;
                let b = (i32::from(padded[p00 + 2])
                    + i32::from(padded[p01 + 2])
                    + i32::from(padded[p10 + 2])
                    + i32::from(padded[p11 + 2])
                    + 2)
                    >> 2;
                let expected_u =
                    (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
                let expected_v =
                    (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
                assert_eq!(fast.data[uv_base + cy * pw_u + cx * 2], expected_u);
                assert_eq!(fast.data[uv_base + cy * pw_u + cx * 2 + 1], expected_v);
            }
        }
    }
}
