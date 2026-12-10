//! Secrets kept on disk (device private key, fixed-password verifier, TOTP secret).
//!
//! On Windows the bytes are sealed with DPAPI for the current account, so a copied file or disk
//! is useless elsewhere. On macOS and Linux they stay in `0600` files: the Keychain asks the user
//! again after every update of an app without a signing identity, and the Secret Service is locked
//! on machines that log in automatically. Either prompt would stop an unattended host.

use std::fs;
use std::io;
use std::path::Path;

#[cfg(windows)]
const DPAPI_PREFIX: &str = "dpapi1:";

/// Why a secret file could not be returned.
#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("secret file I/O failed: {0}")]
    Io(#[from] io::Error),
    /// The file was sealed by another account or machine, or is damaged.
    #[error("secret cannot be unsealed on this account: {0}")]
    Unreadable(String),
}

/// Reads a secret. A file written in the clear by an older version is sealed in place.
pub fn read_secret(path: &Path) -> Result<Option<Vec<u8>>, SecretError> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    #[cfg(windows)]
    {
        if let Some(body) = raw.strip_prefix(DPAPI_PREFIX.as_bytes()) {
            let text = std::str::from_utf8(body)
                .map_err(|e| SecretError::Unreadable(e.to_string()))?
                .trim();
            let sealed = decode_hex(text)
                .ok_or_else(|| SecretError::Unreadable("damaged file".to_owned()))?;
            return dpapi::unseal(&sealed)
                .map(Some)
                .map_err(SecretError::Unreadable);
        }
        if let Err(e) = write_secret(path, &raw) {
            tracing::warn!(path = %path.display(), error = %e, "Could not seal an existing secret file");
        }
    }
    Ok(Some(raw))
}

/// Writes a secret. The old file stays intact until the new one is complete and readable.
pub fn write_secret(path: &Path, secret: &[u8]) -> Result<(), SecretError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(windows)]
    let payload = {
        let sealed = dpapi::seal(secret).map_err(SecretError::Unreadable)?;
        if dpapi::unseal(&sealed).as_deref() != Ok(secret) {
            return Err(SecretError::Unreadable(
                "the sealed copy did not read back".to_owned(),
            ));
        }
        format!("{DPAPI_PREFIX}{}\n", encode_hex(&sealed)).into_bytes()
    };
    #[cfg(not(windows))]
    let payload = secret.to_vec();

    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let tmp = path.with_file_name(name);
    let result = write_private(&tmp, &payload).and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(result?)
}

/// Removes a secret; a missing file is fine.
pub fn remove_secret(path: &Path) -> Result<(), SecretError> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(windows)]
fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[cfg(windows)]
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

#[cfg(windows)]
mod dpapi {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use windows::core::w;

    fn blob(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB, String> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(bytes.len()).map_err(|_| "secret too large".to_owned())?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }

    fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        if out.pbData.is_null() {
            return Vec::new();
        }
        // SAFETY: DPAPI returned `cbData` bytes at `pbData`, allocated with LocalAlloc and now
        // owned by us. Nothing uses the pointer after LocalFree.
        unsafe {
            let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
            let copy = bytes.to_vec();
            bytes.fill(0);
            let _ = LocalFree(Some(HLOCAL(out.pbData.cast())));
            copy
        }
    }

    pub fn seal(secret: &[u8]) -> Result<Vec<u8>, String> {
        let input = blob(secret)?;
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: `input` borrows `secret`, which outlives the call; DPAPI only reads it.
        unsafe {
            CryptProtectData(
                &input,
                w!("OmniDesk"),
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        }
        .map_err(|e| e.to_string())?;
        Ok(take(out))
    }

    pub fn unseal(sealed: &[u8]) -> Result<Vec<u8>, String> {
        let input = blob(sealed)?;
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: as in `seal`.
        unsafe {
            CryptUnprotectData(
                &input,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        }
        .map_err(|e| e.to_string())?;
        Ok(take(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_round_trip_and_leave_no_temporary_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        assert!(read_secret(&path).unwrap().is_none());
        write_secret(&path, b"first").unwrap();
        write_secret(&path, b"second").unwrap();
        assert_eq!(read_secret(&path).unwrap().as_deref(), Some(&b"second"[..]));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        remove_secret(&path).unwrap();
        remove_secret(&path).unwrap();
        assert!(read_secret(&path).unwrap().is_none());
    }

    #[test]
    fn a_clear_text_file_from_an_older_version_is_still_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, b"legacy").unwrap();
        assert_eq!(read_secret(&path).unwrap().as_deref(), Some(&b"legacy"[..]));
        assert_eq!(read_secret(&path).unwrap().as_deref(), Some(&b"legacy"[..]));
        #[cfg(windows)]
        assert!(!fs::read(&path).unwrap().windows(6).any(|w| w == b"legacy"));
    }

    #[cfg(windows)]
    #[test]
    fn a_damaged_file_is_reported_as_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, b"dpapi1:00ff00ff").unwrap();
        assert!(matches!(
            read_secret(&path),
            Err(SecretError::Unreadable(_))
        ));
    }
}
