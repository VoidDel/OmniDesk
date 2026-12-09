//! Capability negotiation and dirty-tile delta LZ4 screen codec.

use omnidesk_proto::{ChromaSubsampling, CodecFormat, VideoTileWire};
use thiserror::Error;

pub const TILE_SIZE: u32 = 64;

#[derive(Debug, Error)]
pub enum MediaCodecError {
    #[error("invalid RGBA buffer dimensions")]
    BadDimensions,
    #[error("decompression failed: {0}")]
    Decompress(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCodecSupport {
    pub h265: bool,
    pub av1: bool,
    pub h264: bool,
    pub vp9: bool,
    pub tile_lz4: bool,
}

impl Default for PeerCodecSupport {
    fn default() -> Self {
        Self {
            h265: true,
            av1: true,
            h264: true,
            vp9: true,
            tile_lz4: true,
        }
    }
}

/// Negotiates the highest-efficiency common codec across all connected viewers.
pub fn negotiate_codec(host: PeerCodecSupport, viewers: &[PeerCodecSupport]) -> CodecFormat {
    let all = |pred: fn(&PeerCodecSupport) -> bool| pred(&host) && viewers.iter().all(pred);
    if all(|c| c.h265) {
        CodecFormat::H265
    } else if all(|c| c.av1) {
        CodecFormat::Av1
    } else if all(|c| c.h264) {
        CodecFormat::H264
    } else if all(|c| c.vp9) {
        CodecFormat::Vp9
    } else {
        CodecFormat::TileLz4
    }
}

#[inline]
fn fxhash_slice(mut hash: u64, bytes: &[u8]) -> u64 {
    const K: u64 = 0x517cc1b727220a95;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        hash = (hash.rotate_left(5) ^ word).wrapping_mul(K);
    }
    for &b in rem {
        hash = (hash.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
    }
    hash
}

/// Hashes packed `BGRX8` / `BGRA8` pixels while masking out the unused 4th byte (`X`/`A`),
/// since `encode_bgrx` forces output alpha to `255` and undefined `X` bits must never trigger
/// false dirty-tile transmissions.
#[inline]
fn fxhash_bgrx_rgb_slice(mut hash: u64, bytes: &[u8]) -> u64 {
    const K: u64 = 0x517cc1b727220a95;
    const RGB_PAIR_MASK_LE: u64 = 0x00FF_FFFF_00FF_FFFF;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk) & RGB_PAIR_MASK_LE;
        hash = (hash.rotate_left(5) ^ word).wrapping_mul(K);
    }
    if rem.len() >= 4 {
        let px = u32::from_le_bytes([rem[0], rem[1], rem[2], 0]);
        hash = (hash.rotate_left(5) ^ u64::from(px)).wrapping_mul(K);
    }
    hash
}

/// Pure-Rust dirty-tile LZ4 screen encoder supporting zero-byte skip on static regions.
pub struct TileDeltaEncoder {
    width: u32,
    height: u32,
    tile_hashes: Vec<Option<u64>>,
}

impl TileDeltaEncoder {
    pub fn new(width: u32, height: u32) -> Self {
        let cols = width.div_ceil(TILE_SIZE) as usize;
        let rows = height.div_ceil(TILE_SIZE) as usize;
        Self {
            width,
            height,
            tile_hashes: vec![None; cols * rows],
        }
    }

    pub fn reset(&mut self) {
        self.tile_hashes.fill(None);
    }

    /// Ultra-fast zero-copy BGRX/BGRA dirty-tile encoder (ideal for Linux X11 MIT-SHM shared memory).
    /// Hashes BGRX rows directly in-place and converts BGRX->RGBA ONLY for tiles that actually changed!
    pub fn encode_bgrx(
        &mut self,
        bgrx: &[u8],
        force_keyframe: bool,
        _chroma: ChromaSubsampling,
    ) -> Result<Vec<VideoTileWire>, MediaCodecError> {
        let expected = (self.width as usize) * (self.height as usize) * 4;
        if bgrx.len() < expected {
            return Err(MediaCodecError::BadDimensions);
        }

        let cols = self.width.div_ceil(TILE_SIZE);
        let rows = self.height.div_ceil(TILE_SIZE);
        let mut tiles = Vec::new();
        let mut raw_tile = Vec::with_capacity((TILE_SIZE * TILE_SIZE * 4) as usize);
        let stride = (self.width * 4) as usize;

        for ty in 0..rows {
            for tx in 0..cols {
                let x0 = tx * TILE_SIZE;
                let y0 = ty * TILE_SIZE;
                let tw = (self.width - x0).min(TILE_SIZE);
                let th = (self.height - y0).min(TILE_SIZE);
                let row_bytes = (tw * 4) as usize;

                // Hash BGRX RGB channels directly in-place — zero allocation & zero swizzle for unchanged tiles!
                let mut digest: u64 = 0xcbf29ce484222325;
                let mut offset = (y0 as usize) * stride + (x0 as usize) * 4;
                for _ in 0..th {
                    digest = fxhash_bgrx_rgb_slice(digest, &bgrx[offset..offset + row_bytes]);
                    offset += stride;
                }

                let idx = (ty * cols + tx) as usize;
                if !force_keyframe && self.tile_hashes[idx] == Some(digest) {
                    continue;
                }
                self.tile_hashes[idx] = Some(digest);

                // Convert BGRX -> RGBA ONLY for this dirty 64x64 tile (16 KB!)
                raw_tile.clear();
                let mut copy_off = (y0 as usize) * stride + (x0 as usize) * 4;
                for _ in 0..th {
                    let row_src = &bgrx[copy_off..copy_off + row_bytes];
                    for px in row_src.as_chunks::<4>().0 {
                        raw_tile.push(px[2]);
                        raw_tile.push(px[1]);
                        raw_tile.push(px[0]);
                        raw_tile.push(255);
                    }
                    copy_off += stride;
                }

                let compressed = lz4_flex::compress_prepend_size(&raw_tile);
                tiles.push(VideoTileWire {
                    x: x0 as u16,
                    y: y0 as u16,
                    width: tw as u16,
                    height: th as u16,
                    lz4_rgba: compressed,
                });
            }
        }
        Ok(tiles)
    }

    pub fn encode_rgba(
        &mut self,
        rgba: &[u8],
        force_keyframe: bool,
        _chroma: ChromaSubsampling,
    ) -> Result<Vec<VideoTileWire>, MediaCodecError> {
        let expected = (self.width as usize) * (self.height as usize) * 4;
        if rgba.len() != expected {
            return Err(MediaCodecError::BadDimensions);
        }

        let cols = self.width.div_ceil(TILE_SIZE);
        let rows = self.height.div_ceil(TILE_SIZE);
        let mut tiles = Vec::new();
        let mut raw_tile = Vec::with_capacity((TILE_SIZE * TILE_SIZE * 4) as usize);

        for ty in 0..rows {
            for tx in 0..cols {
                let x0 = tx * TILE_SIZE;
                let y0 = ty * TILE_SIZE;
                let tw = (self.width - x0).min(TILE_SIZE);
                let th = (self.height - y0).min(TILE_SIZE);
                let row_bytes = (tw * 4) as usize;
                let stride = (self.width * 4) as usize;

                // Fast in-place 64-bit word hash BEFORE copying any bytes!
                let mut digest: u64 = 0xcbf29ce484222325;
                let mut offset = (y0 as usize) * stride + (x0 as usize) * 4;
                for _ in 0..th {
                    digest = fxhash_slice(digest, &rgba[offset..offset + row_bytes]);
                    offset += stride;
                }

                let idx = (ty * cols + tx) as usize;
                if !force_keyframe && self.tile_hashes[idx] == Some(digest) {
                    continue;
                }
                self.tile_hashes[idx] = Some(digest);

                // Only copy & LZ4-compress tiles that actually changed!
                raw_tile.clear();
                let mut copy_off = (y0 as usize) * stride + (x0 as usize) * 4;
                for _ in 0..th {
                    raw_tile.extend_from_slice(&rgba[copy_off..copy_off + row_bytes]);
                    copy_off += stride;
                }

                let compressed = lz4_flex::compress_prepend_size(&raw_tile);
                tiles.push(VideoTileWire {
                    x: x0 as u16,
                    y: y0 as u16,
                    width: tw as u16,
                    height: th as u16,
                    lz4_rgba: compressed,
                });
            }
        }
        Ok(tiles)
    }
}

/// Reconstructs full RGBA canvas frames by applying incoming LZ4 delta tiles.
pub struct TileDeltaDecoder {
    width: u32,
    height: u32,
    canvas_rgba: Vec<u8>,
}

pub type DecodedRgbaTile = (u16, u16, u16, u16, Vec<u8>);

impl TileDeltaDecoder {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            canvas_rgba: vec![0u8; (width as usize) * (height as usize) * 4],
        }
    }

    /// Decompresses incoming dirty tiles directly for incremental GPU texture sub-region rendering
    /// without allocating or re-encoding a full 4K/5K framebuffer.
    pub fn decode_dirty_tiles(
        tiles: &[VideoTileWire],
    ) -> Result<Vec<DecodedRgbaTile>, MediaCodecError> {
        let mut out = Vec::with_capacity(tiles.len());
        for tile in tiles {
            let raw = lz4_flex::decompress_size_prepended(&tile.lz4_rgba)
                .map_err(|e| MediaCodecError::Decompress(e.to_string()))?;
            let expected = usize::from(tile.width) * usize::from(tile.height) * 4;
            if raw.len() != expected {
                return Err(MediaCodecError::BadDimensions);
            }
            out.push((tile.x, tile.y, tile.width, tile.height, raw));
        }
        Ok(out)
    }

    pub fn apply_tiles(&mut self, tiles: &[VideoTileWire]) -> Result<&[u8], MediaCodecError> {
        for tile in tiles {
            let raw = lz4_flex::decompress_size_prepended(&tile.lz4_rgba)
                .map_err(|e| MediaCodecError::Decompress(e.to_string()))?;
            let tw = u32::from(tile.width);
            let th = u32::from(tile.height);
            let x0 = u32::from(tile.x);
            let y0 = u32::from(tile.y);
            if raw.len() != (tw * th * 4) as usize || x0 + tw > self.width || y0 + th > self.height
            {
                return Err(MediaCodecError::BadDimensions);
            }
            for row in 0..th {
                let src_off = (row * tw * 4) as usize;
                let dst_off = (((y0 + row) * self.width + x0) * 4) as usize;
                let len = (tw * 4) as usize;
                self.canvas_rgba[dst_off..dst_off + len]
                    .copy_from_slice(&raw[src_off..src_off + len]);
            }
        }
        Ok(&self.canvas_rgba)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_tile_delta_skips_unchanged_regions_and_reconstructs_exact_pixels() {
        let w = 160;
        let h = 120;
        let mut frame = vec![24u8; (w * h * 4) as usize];
        let mut enc = TileDeltaEncoder::new(w, h);
        let mut dec = TileDeltaDecoder::new(w, h);

        let key_tiles = enc
            .encode_rgba(&frame, true, ChromaSubsampling::Yuv444)
            .unwrap();
        assert!(!key_tiles.is_empty());
        assert_eq!(dec.apply_tiles(&key_tiles).unwrap(), frame.as_slice());

        // Static frame produces zero delta tiles.
        let static_tiles = enc
            .encode_rgba(&frame, false, ChromaSubsampling::Yuv444)
            .unwrap();
        assert!(static_tiles.is_empty());

        // Mutating one pixel updates exactly one 64x64 tile.
        frame[0] = 250;
        let delta = enc
            .encode_rgba(&frame, false, ChromaSubsampling::Yuv444)
            .unwrap();
        assert_eq!(delta.len(), 1);
        assert_eq!(dec.apply_tiles(&delta).unwrap(), frame.as_slice());
    }

    #[test]
    fn encode_bgrx_ignores_unused_alpha_noise_and_seeds_uninitialized_tiles() {
        let w = 128;
        let h = 64;
        let mut bgrx = vec![0u8; (w * h * 4) as usize];
        for px in 0..(w * h) as usize {
            bgrx[px * 4] = 40; // B
            bgrx[px * 4 + 1] = 80; // G
            bgrx[px * 4 + 2] = 120; // R
            bgrx[px * 4 + 3] = 0x00; // GDI/DXGI undefined X byte
        }
        let mut enc = TileDeltaEncoder::new(w, h);
        let mut dec = TileDeltaDecoder::new(w, h);

        // Even with force_keyframe=false on a fresh encoder, Option<u64> ensures every tile seeds.
        let init_tiles = enc
            .encode_bgrx(&bgrx, false, ChromaSubsampling::Yuv444)
            .unwrap();
        assert_eq!(init_tiles.len(), 2);
        let canvas = dec.apply_tiles(&init_tiles).unwrap();
        assert_eq!(&canvas[0..4], &[120, 80, 40, 0xFF]);

        // Changing only the undefined BGRX 4th byte must emit 0 false dirty tiles.
        for px in 0..(w * h) as usize {
            bgrx[px * 4 + 3] = (px as u8).wrapping_mul(37) ^ 0xFF;
        }
        let noisy_alpha_tiles = enc
            .encode_bgrx(&bgrx, false, ChromaSubsampling::Yuv444)
            .unwrap();
        assert!(noisy_alpha_tiles.is_empty());

        // Changing 1 RGB byte in the second 64x64 tile emits only that single tile.
        let second_tile_px = 70usize;
        bgrx[second_tile_px * 4 + 2] = 222;
        let delta = enc
            .encode_bgrx(&bgrx, false, ChromaSubsampling::Yuv444)
            .unwrap();
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].x, 64);
        assert_eq!(delta[0].y, 0);
        let updated = dec.apply_tiles(&delta).unwrap();
        assert_eq!(updated[second_tile_px * 4], 222);
        assert_eq!(updated[second_tile_px * 4 + 3], 0xFF);
    }
}
