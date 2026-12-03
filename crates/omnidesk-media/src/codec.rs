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

impl PeerCodecSupport {
    /// Capabilities truthfully backed by the built-in pure-Rust codec engine (`TileLz4`).
    pub fn implemented_local() -> Self {
        Self {
            h265: false,
            av1: false,
            h264: false,
            vp9: false,
            tile_lz4: true,
        }
    }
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

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Pure-Rust dirty-tile LZ4 screen encoder supporting zero-byte skip on static regions.
pub struct TileDeltaEncoder {
    width: u32,
    height: u32,
    tile_hashes: Vec<u64>,
}

impl TileDeltaEncoder {
    pub fn new(width: u32, height: u32) -> Self {
        let cols = width.div_ceil(TILE_SIZE) as usize;
        let rows = height.div_ceil(TILE_SIZE) as usize;
        Self {
            width,
            height,
            tile_hashes: vec![0; cols * rows],
        }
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

                raw_tile.clear();
                for row in 0..th {
                    let start = (((y0 + row) * self.width + x0) * 4) as usize;
                    let end = start + (tw * 4) as usize;
                    raw_tile.extend_from_slice(&rgba[start..end]);
                }

                let idx = (ty * cols + tx) as usize;
                let digest = fnv1a64(&raw_tile);
                if !force_keyframe && self.tile_hashes[idx] == digest {
                    continue;
                }
                self.tile_hashes[idx] = digest;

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

impl TileDeltaDecoder {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            canvas_rgba: vec![0u8; (width as usize) * (height as usize) * 4],
        }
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
}
