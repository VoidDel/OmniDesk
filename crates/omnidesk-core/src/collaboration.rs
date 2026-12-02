//! In-session text chat, remote whiteboard annotations, and `.omrec` stream session recording.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use thiserror::Error;

const OMREC_MAGIC: &[u8; 6] = b"OMREC\x01";

#[derive(Debug, Error)]
pub enum RecordingError {
    #[error("recording I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid .omrec container header")]
    InvalidHeader,
    #[error("serialization error: {0}")]
    Codec(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatMessage {
    pub sender_id: String,
    pub body: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhiteboardStroke {
    pub stroke_id: u64,
    pub author_id: String,
    pub color_hex: String,
    pub points_norm: Vec<(f32, f32)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingMetadata {
    pub session_id: String,
    pub target_id: String,
    pub width: u16,
    pub height: u16,
    pub started_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedChunk {
    pub offset_ms: u32,
    pub payload: Vec<u8>,
}

/// Writes an `.omrec` stream container without re-encoding video frames.
pub struct SessionRecorder<W: Write> {
    writer: W,
    chunks_written: u64,
}

impl<W: Write> SessionRecorder<W> {
    pub fn start(mut writer: W, meta: &RecordingMetadata) -> Result<Self, RecordingError> {
        writer.write_all(OMREC_MAGIC)?;
        let meta_bytes =
            serde_json::to_vec(meta).map_err(|e| RecordingError::Codec(e.to_string()))?;
        let meta_len = u32::try_from(meta_bytes.len())
            .map_err(|_| RecordingError::Codec("metadata too large".to_owned()))?;
        writer.write_all(&meta_len.to_le_bytes())?;
        writer.write_all(&meta_bytes)?;
        Ok(Self {
            writer,
            chunks_written: 0,
        })
    }

    pub fn write_chunk(&mut self, offset_ms: u32, payload: &[u8]) -> Result<(), RecordingError> {
        let len = u32::try_from(payload.len())
            .map_err(|_| RecordingError::Codec("chunk too large".to_owned()))?;
        self.writer.write_all(&offset_ms.to_le_bytes())?;
        self.writer.write_all(&len.to_le_bytes())?;
        self.writer.write_all(payload)?;
        self.chunks_written += 1;
        Ok(())
    }

    pub fn chunks_written(&self) -> u64 {
        self.chunks_written
    }

    pub fn into_inner(self) -> W {
        self.writer
    }
}

pub fn read_recording<R: Read>(
    mut reader: R,
) -> Result<(RecordingMetadata, Vec<RecordedChunk>), RecordingError> {
    let mut magic = [0u8; 6];
    reader.read_exact(&mut magic)?;
    if &magic != OMREC_MAGIC {
        return Err(RecordingError::InvalidHeader);
    }
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let meta_len = u32::from_le_bytes(len_buf) as usize;
    let mut meta_bytes = vec![0u8; meta_len];
    reader.read_exact(&mut meta_bytes)?;
    let meta: RecordingMetadata =
        serde_json::from_slice(&meta_bytes).map_err(|e| RecordingError::Codec(e.to_string()))?;

    let mut chunks = Vec::new();
    loop {
        let mut hdr = [0u8; 8];
        match reader.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(RecordingError::Io(e)),
        }
        let offset_ms = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload)?;
        chunks.push(RecordedChunk { offset_ms, payload });
    }
    Ok((meta, chunks))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn omrec_container_roundtrips_metadata_and_stream_chunks() {
        let meta = RecordingMetadata {
            session_id: "sess-01".to_owned(),
            target_id: "829401552".to_owned(),
            width: 1920,
            height: 1080,
            started_at_ms: 1_700_000_000_000,
        };
        let mut rec = SessionRecorder::start(Vec::new(), &meta).expect("start recorder");
        rec.write_chunk(0, b"keyframe-0").expect("chunk 0");
        rec.write_chunk(16, b"delta-1").expect("chunk 1");
        assert_eq!(rec.chunks_written(), 2);

        let bytes = rec.into_inner();
        let (decoded_meta, chunks) = read_recording(Cursor::new(bytes)).expect("read recording");
        assert_eq!(decoded_meta, meta);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[1].offset_ms, 16);
        assert_eq!(chunks[1].payload, b"delta-1");
    }
}
