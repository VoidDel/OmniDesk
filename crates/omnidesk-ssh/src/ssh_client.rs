//! Pure-Rust SSHv2 (`russh`) + SFTP (`russh-sftp`) session manager with TOFU/Strict host-key verification.

use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use russh::ChannelMsg;
use russh::client;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{
    HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key, ssh_key,
};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::{DEFAULT_PTY_RING_BYTES, RingScrollback};

#[derive(Debug, Error)]
pub enum SshClientError {
    #[error("SSH host key mismatch for {host} (expected {expected}, got {actual})")]
    HostKeyMismatch {
        host: String,
        expected: String,
        actual: String,
    },
    #[error("unknown SSH host key for {0} under strict policy")]
    UnknownHostKey(String),
    #[error("SSH I/O error: {0}")]
    Io(String),
    #[error("SSH protocol error: {0}")]
    Protocol(String),
    #[error("SSH authentication rejected for user {0}")]
    AuthenticationFailed(String),
    #[error("SSH session not found: {0}")]
    SessionNotFound(String),
    #[error("SFTP subsystem error: {0}")]
    Sftp(String),
}

impl From<russh::Error> for SshClientError {
    fn from(err: russh::Error) -> Self {
        Self::Protocol(err.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SshAuthMethod {
    Password,
    Ed25519PrivateKey { key_label: String },
    SshAgent,
}

#[derive(Debug, Clone)]
pub enum SshCredentials {
    Password(String),
    PrivateKeyPem {
        pem: String,
        passphrase: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshConnectionProfile {
    pub profile_id: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuthMethod,
    /// Optional OmniDesk peer ID to tunnel SSH over E2EE P2P when target has no public IP.
    pub via_omnidesk_peer: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyPolicy {
    TrustOnFirstUse,
    StrictKnownHosts,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpDirEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_ms: u64,
}

#[derive(Default)]
pub struct KnownHostsStore {
    fingerprints: RwLock<HashMap<String, String>>,
}

impl KnownHostsStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_map(entries: HashMap<String, String>) -> Self {
        Self {
            fingerprints: RwLock::new(entries),
        }
    }

    pub fn snapshot_map(&self) -> HashMap<String, String> {
        self.fingerprints.read().clone()
    }

    pub fn pinned_fingerprint(&self, host_port: &str) -> Option<String> {
        self.fingerprints.read().get(host_port).cloned()
    }

    pub fn verify_or_pin(
        &self,
        host_port: &str,
        presented_sha256_fp: &str,
        policy: HostKeyPolicy,
    ) -> Result<(), SshClientError> {
        if let Some(existing) = self.fingerprints.read().get(host_port) {
            if existing == presented_sha256_fp {
                return Ok(());
            }
            return Err(SshClientError::HostKeyMismatch {
                host: host_port.to_owned(),
                expected: existing.clone(),
                actual: presented_sha256_fp.to_owned(),
            });
        }

        match policy {
            HostKeyPolicy::TrustOnFirstUse => {
                self.fingerprints
                    .write()
                    .insert(host_port.to_owned(), presented_sha256_fp.to_owned());
                Ok(())
            }
            HostKeyPolicy::StrictKnownHosts => {
                Err(SshClientError::UnknownHostKey(host_port.to_owned()))
            }
        }
    }
}

struct VerifiedClientHandler {
    host_label: String,
    policy: HostKeyPolicy,
    known_hosts: Arc<KnownHostsStore>,
}

impl client::Handler for VerifiedClientHandler {
    type Error = SshClientError;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Host certificates are never offered in the key exchange, and no CA is configured.
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_key else {
            return Ok(false);
        };
        let sha256_fp = key.fingerprint(HashAlg::Sha256).to_string();
        self.known_hosts
            .verify_or_pin(&self.host_label, &sha256_fp, self.policy)?;
        Ok(true)
    }
}

enum SshPtyCommand {
    Write(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

struct ActiveSshSession {
    host_label: String,
    ssh_handle: tokio::sync::Mutex<client::Handle<VerifiedClientHandler>>,
    pty_tx: mpsc::UnboundedSender<SshPtyCommand>,
    scrollback: Arc<Mutex<RingScrollback>>,
    active: Arc<AtomicBool>,
}

fn random_ed25519_key() -> Result<PrivateKey, SshClientError> {
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed)), "")
        .map_err(|e| SshClientError::Protocol(e.to_string()))
}

/// Generates a fresh OpenSSH-formatted Ed25519 private key PEM string.
pub fn generate_ed25519_private_key_pem() -> Result<String, SshClientError> {
    random_ed25519_key()?
        .to_openssh(ssh_key::LineEnding::LF)
        .map(|z| z.to_string())
        .map_err(|e| SshClientError::Protocol(e.to_string()))
}

/// Multiplexed SSHv2 client manager supporting interactive PTY shells and SFTP channels
/// over either Direct TCP (`:22`) or local P2P `PortForwardMux` streams.
pub struct SshSessionManager {
    known_hosts: Arc<KnownHostsStore>,
    sessions: Mutex<HashMap<String, Arc<ActiveSshSession>>>,
}

impl Default for SshSessionManager {
    fn default() -> Self {
        Self::new(Arc::new(KnownHostsStore::new()))
    }
}

impl SshSessionManager {
    pub fn new(known_hosts: Arc<KnownHostsStore>) -> Self {
        Self {
            known_hosts,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn known_hosts(&self) -> &Arc<KnownHostsStore> {
        &self.known_hosts
    }

    /// Connects to a TCP SSH endpoint (`host:port`), verifies its host key under `policy`,
    /// authenticates, and opens an interactive `xterm-256color` PTY shell.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        host_label_override: Option<&str>,
        username: &str,
        creds: &SshCredentials,
        policy: HostKeyPolicy,
        cols: u16,
        rows: u16,
    ) -> Result<String, SshClientError> {
        let addr = format!("{host}:{port}");
        let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr))
            .await
            .map_err(|_| SshClientError::Io(format!("SSH TCP connect timed out to {addr}")))?
            .map_err(|e| SshClientError::Io(format!("SSH TCP connect failed to {addr}: {e}")))?;
        let _ = stream.set_nodelay(true);
        let label = host_label_override.unwrap_or(&addr);
        self.connect_stream(label, stream, username, creds, policy, cols, rows)
            .await
    }

    /// Runs a full SSHv2 handshake, authentication, and PTY open over any async byte stream.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_stream<S>(
        &self,
        host_label: &str,
        stream: S,
        username: &str,
        creds: &SshCredentials,
        policy: HostKeyPolicy,
        cols: u16,
        rows: u16,
    ) -> Result<String, SshClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let config = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(3600)),
            keepalive_interval: Some(Duration::from_secs(25)),
            keepalive_max: 4,
            ..client::Config::default()
        });
        let handler = VerifiedClientHandler {
            host_label: host_label.to_owned(),
            policy,
            known_hosts: Arc::clone(&self.known_hosts),
        };

        let mut handle = tokio::time::timeout(
            Duration::from_secs(15),
            client::connect_stream(config, stream, handler),
        )
        .await
        .map_err(|_| SshClientError::Io(format!("SSH handshake timed out for {host_label}")))??;

        let auth_res = match creds {
            SshCredentials::Password(password) => {
                handle.authenticate_password(username, password).await?
            }
            SshCredentials::PrivateKeyPem { pem, passphrase } => {
                let decoded = decode_secret_key(pem, passphrase.as_deref()).map_err(|e| {
                    SshClientError::Protocol(format!("invalid SSH private key: {e}"))
                })?;
                let best_rsa_hash = if decoded.algorithm().is_rsa() {
                    handle
                        .best_supported_rsa_hash()
                        .await
                        .ok()
                        .flatten()
                        .flatten()
                        .or(Some(HashAlg::Sha256))
                } else {
                    None
                };
                let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(decoded), best_rsa_hash);
                handle
                    .authenticate_publickey(username, key_with_alg)
                    .await?
            }
        };

        if !auth_res.success() {
            return Err(SshClientError::AuthenticationFailed(username.to_owned()));
        }

        let mut channel = handle.channel_open_session().await?;
        channel
            .request_pty(
                true,
                "xterm-256color",
                u32::from(cols.max(20)),
                u32::from(rows.max(10)),
                0,
                0,
                &[],
            )
            .await?;
        channel.request_shell(true).await?;

        let scrollback = Arc::new(Mutex::new(RingScrollback::new(DEFAULT_PTY_RING_BYTES)));
        let active = Arc::new(AtomicBool::new(true));
        let (pty_tx, mut pty_rx) = mpsc::unbounded_channel::<SshPtyCommand>();

        let ring_clone = Arc::clone(&scrollback);
        let active_clone = Arc::clone(&active);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    msg = channel.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) => {
                                ring_clone.lock().push_bytes(&data);
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                ring_clone.lock().push_bytes(&data);
                            }
                            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                                break;
                            }
                            _ => {}
                        }
                    }
                    cmd = pty_rx.recv() => {
                        match cmd {
                            Some(SshPtyCommand::Write(bytes)) => {
                                if channel.data(&bytes[..]).await.is_err() {
                                    break;
                                }
                            }
                            Some(SshPtyCommand::Resize { cols, rows }) => {
                                let _ = channel
                                    .window_change(
                                        u32::from(cols.max(20)),
                                        u32::from(rows.max(10)),
                                        0,
                                        0,
                                    )
                                    .await;
                            }
                            Some(SshPtyCommand::Close) | None => {
                                let _ = channel.eof().await;
                                let _ = channel.close().await;
                                break;
                            }
                        }
                    }
                }
            }
            active_clone.store(false, Ordering::Release);
        });

        let session_id = format!("ssh-{}", Uuid::new_v4());
        self.sessions.lock().insert(
            session_id.clone(),
            Arc::new(ActiveSshSession {
                host_label: host_label.to_owned(),
                ssh_handle: tokio::sync::Mutex::new(handle),
                pty_tx,
                scrollback,
                active,
            }),
        );
        Ok(session_id)
    }

    pub fn host_label(&self, session_id: &str) -> Option<String> {
        self.sessions
            .lock()
            .get(session_id)
            .map(|s| s.host_label.clone())
    }

    pub fn is_active(&self, session_id: &str) -> bool {
        self.sessions
            .lock()
            .get(session_id)
            .is_some_and(|s| s.active.load(Ordering::Acquire))
    }

    pub fn write_input(&self, session_id: &str, data: &[u8]) -> Result<(), SshClientError> {
        let session = self
            .sessions
            .lock()
            .get(session_id)
            .cloned()
            .ok_or_else(|| SshClientError::SessionNotFound(session_id.to_owned()))?;
        session
            .pty_tx
            .send(SshPtyCommand::Write(data.to_vec()))
            .map_err(|_| SshClientError::Io("SSH PTY channel already closed".to_owned()))
    }

    pub fn read_output(
        &self,
        session_id: &str,
        cursor: u64,
    ) -> Result<(Vec<u8>, u64, bool), SshClientError> {
        let session = self
            .sessions
            .lock()
            .get(session_id)
            .cloned()
            .ok_or_else(|| SshClientError::SessionNotFound(session_id.to_owned()))?;
        let (bytes, next_cursor) = session.scrollback.lock().read_since(cursor);
        let active = session.active.load(Ordering::Acquire);
        Ok((bytes, next_cursor, active))
    }

    pub fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<(), SshClientError> {
        let session = self
            .sessions
            .lock()
            .get(session_id)
            .cloned()
            .ok_or_else(|| SshClientError::SessionNotFound(session_id.to_owned()))?;
        session
            .pty_tx
            .send(SshPtyCommand::Resize { cols, rows })
            .map_err(|_| SshClientError::Io("SSH PTY channel already closed".to_owned()))
    }

    pub async fn close_session(&self, session_id: &str) -> bool {
        let removed = self.sessions.lock().remove(session_id);
        if let Some(session) = removed {
            let _ = session.pty_tx.send(SshPtyCommand::Close);
            let handle = session.ssh_handle.lock().await;
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "closed by user", "en")
                .await;
            true
        } else {
            false
        }
    }

    async fn open_sftp(&self, session_id: &str) -> Result<SftpSession, SshClientError> {
        let session = self
            .sessions
            .lock()
            .get(session_id)
            .cloned()
            .ok_or_else(|| SshClientError::SessionNotFound(session_id.to_owned()))?;
        let channel = {
            let guard = session.ssh_handle.lock().await;
            guard.channel_open_session().await?
        };
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| SshClientError::Sftp(format!("request sftp subsystem failed: {e}")))?;
        SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| SshClientError::Sftp(format!("SFTP init failed: {e}")))
    }

    /// Lists a remote directory over a multiplexed `sftp` channel on an existing SSH session.
    pub async fn sftp_list_dir(
        &self,
        session_id: &str,
        path: Option<&str>,
    ) -> Result<(String, Vec<SftpDirEntry>), SshClientError> {
        let sftp = self.open_sftp(session_id).await?;
        let requested = path.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(".");
        let canonical = sftp
            .canonicalize(requested)
            .await
            .unwrap_or_else(|_| requested.to_owned());
        let dir = sftp
            .read_dir(&canonical)
            .await
            .map_err(|e| SshClientError::Sftp(format!("read_dir({canonical}) failed: {e}")))?;

        let mut entries = Vec::new();
        for entry in dir {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let meta = entry.metadata();
            let is_dir = meta.is_dir();
            let size_bytes = meta.size.unwrap_or(0);
            let modified_ms = u64::from(meta.mtime.unwrap_or(0)) * 1000;
            let full_path = if canonical == "/" {
                format!("/{name}")
            } else {
                format!("{}/{name}", canonical.trim_end_matches('/'))
            };
            entries.push(SftpDirEntry {
                name,
                path: full_path,
                is_dir,
                size_bytes,
                modified_ms,
            });
        }
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        let _ = sftp.close().await;
        Ok((canonical, entries))
    }

    /// Downloads a remote file via `russh-sftp` over an active SSH session.
    pub async fn sftp_read_file(
        &self,
        session_id: &str,
        remote_path: &str,
    ) -> Result<Vec<u8>, SshClientError> {
        let sftp = self.open_sftp(session_id).await?;
        let mut file = sftp
            .open_with_flags(remote_path, OpenFlags::READ)
            .await
            .map_err(|e| SshClientError::Sftp(format!("open({remote_path}) failed: {e}")))?;
        let mut out = Vec::new();
        file.read_to_end(&mut out)
            .await
            .map_err(|e| SshClientError::Sftp(format!("read({remote_path}) failed: {e}")))?;
        let _ = file.shutdown().await;
        let _ = sftp.close().await;
        Ok(out)
    }

    /// Uploads a byte buffer to `remote_path` via `russh-sftp` over an active SSH session.
    pub async fn sftp_write_file(
        &self,
        session_id: &str,
        remote_path: &str,
        data: &[u8],
    ) -> Result<(), SshClientError> {
        let sftp = self.open_sftp(session_id).await?;
        let mut file = sftp
            .open_with_flags(
                remote_path,
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            )
            .await
            .map_err(|e| SshClientError::Sftp(format!("create({remote_path}) failed: {e}")))?;
        file.write_all(data)
            .await
            .map_err(|e| SshClientError::Sftp(format!("write({remote_path}) failed: {e}")))?;
        file.flush()
            .await
            .map_err(|e| SshClientError::Sftp(format!("flush({remote_path}) failed: {e}")))?;
        let _ = file.shutdown().await;
        let _ = sftp.close().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::server::{Auth, Msg, Server as _, Session as ServerSession};
    use russh::{Channel, ChannelId, Pty};
    use russh_sftp::protocol::{
        Data, File, FileAttributes, Handle, Name, OpenFlags as ServerOpenFlags, SftpHandle, Status,
        StatusCode, Version,
    };
    use tokio::net::TcpListener;

    #[test]
    fn tofu_pins_first_fingerprint_and_rejects_mitm_change() {
        let store = KnownHostsStore::new();
        store
            .verify_or_pin(
                "prod.example.com:22",
                "SHA256:abc123",
                HostKeyPolicy::TrustOnFirstUse,
            )
            .expect("first tofu");
        store
            .verify_or_pin(
                "prod.example.com:22",
                "SHA256:abc123",
                HostKeyPolicy::StrictKnownHosts,
            )
            .expect("subsequent strict match");
        assert!(matches!(
            store.verify_or_pin(
                "prod.example.com:22",
                "SHA256:evil999",
                HostKeyPolicy::TrustOnFirstUse
            ),
            Err(SshClientError::HostKeyMismatch { .. })
        ));
    }

    #[derive(Clone, Default)]
    struct LoopbackSshServer {
        files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        channels: Arc<tokio::sync::Mutex<HashMap<ChannelId, Channel<Msg>>>>,
        shell_channels: Arc<Mutex<std::collections::HashSet<ChannelId>>>,
    }

    impl russh::server::Server for LoopbackSshServer {
        type Handler = Self;

        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            Self {
                files: Arc::clone(&self.files),
                channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
                shell_channels: Arc::new(Mutex::new(std::collections::HashSet::new())),
            }
        }
    }

    impl russh::server::Handler for LoopbackSshServer {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            user: &str,
            _public_key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            if user == "devops" {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == "devops" && password == "s3cret!" {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            self.channels.lock().await.insert(channel.id(), channel);
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(Pty, u32)],
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: ChannelId,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            self.shell_channels.lock().insert(channel);
            session.channel_success(channel)?;
            session.data(channel, &b"omnidesk-ssh-ready$ "[..])?;
            Ok(())
        }

        async fn window_change_request(
            &mut self,
            channel: ChannelId,
            col_width: u32,
            row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            let msg = format!("[resize:{col_width}x{row_height}]");
            session.data(channel, msg)?;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            if self.shell_channels.lock().contains(&channel) {
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(data);
                session.data(channel, reply)?;
            }
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel_id: ChannelId,
            name: &str,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            if name == "sftp"
                && let Some(channel) = self.channels.lock().await.remove(&channel_id)
            {
                session.channel_success(channel_id)?;
                let sftp_backend = InMemorySftpHandler {
                    files: Arc::clone(&self.files),
                    handles: HashMap::new(),
                    dir_listed: HashMap::new(),
                    next_handle: 1,
                };
                tokio::spawn(async move {
                    russh_sftp::server::run(channel.into_stream(), sftp_backend).await;
                });
            } else {
                session.channel_failure(channel_id)?;
            }
            Ok(())
        }
    }

    struct InMemorySftpHandler {
        files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        handles: HashMap<String, String>,
        dir_listed: HashMap<String, bool>,
        next_handle: u64,
    }

    impl russh_sftp::server::Handler for InMemorySftpHandler {
        type Error = StatusCode;

        fn unimplemented(&self) -> Self::Error {
            StatusCode::OpUnsupported
        }

        async fn init(
            &mut self,
            _version: u32,
            _extensions: HashMap<String, String>,
        ) -> Result<Version, Self::Error> {
            Ok(Version::new())
        }

        async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
            let norm = if path.is_empty() || path == "." {
                "/workspace".to_owned()
            } else {
                path
            };
            Ok(Name {
                id,
                files: vec![File::dummy(norm)],
            })
        }

        async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
            let h = format!("dir-{}", self.next_handle);
            self.next_handle += 1;
            self.dir_listed.insert(h.clone(), false);
            self.handles.insert(h.clone(), path);
            Ok(Handle {
                id,
                handle: h.into(),
            })
        }

        async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
            let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
            let listed = self
                .dir_listed
                .get_mut(&key)
                .ok_or(StatusCode::BadMessage)?;
            if *listed {
                return Err(StatusCode::Eof);
            }
            *listed = true;
            let map = self.files.lock();
            let mut entries = Vec::new();
            for (path, content) in map.iter() {
                let name = path.rsplit('/').next().unwrap_or(path).to_owned();
                let mut attrs = FileAttributes::empty();
                attrs.size = Some(content.len() as u64);
                attrs.permissions = Some(0o100_644);
                entries.push(File::new(name, attrs));
            }
            Ok(Name { id, files: entries })
        }

        async fn open(
            &mut self,
            id: u32,
            filename: String,
            pflags: ServerOpenFlags,
            _attrs: FileAttributes,
        ) -> Result<Handle, Self::Error> {
            if pflags.contains(ServerOpenFlags::TRUNCATE)
                || (pflags.contains(ServerOpenFlags::CREATE)
                    && !self.files.lock().contains_key(&filename))
            {
                self.files.lock().insert(filename.clone(), Vec::new());
            } else if !self.files.lock().contains_key(&filename) {
                return Err(StatusCode::NoSuchFile);
            }
            let h = format!("file-{}", self.next_handle);
            self.next_handle += 1;
            self.handles.insert(h.clone(), filename);
            Ok(Handle {
                id,
                handle: h.into(),
            })
        }

        async fn write(
            &mut self,
            id: u32,
            handle: SftpHandle,
            offset: u64,
            data: Vec<u8>,
        ) -> Result<Status, Self::Error> {
            let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
            let path = self
                .handles
                .get(&key)
                .ok_or(StatusCode::BadMessage)?
                .clone();
            let mut map = self.files.lock();
            let buf = map.entry(path).or_default();
            let off = offset as usize;
            if buf.len() < off + data.len() {
                buf.resize(off + data.len(), 0);
            }
            buf[off..off + data.len()].copy_from_slice(&data);
            Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: "Ok".to_owned(),
                language_tag: "en-US".to_owned(),
            })
        }

        async fn read(
            &mut self,
            id: u32,
            handle: SftpHandle,
            offset: u64,
            len: u32,
        ) -> Result<Data, Self::Error> {
            let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
            let path = self
                .handles
                .get(&key)
                .ok_or(StatusCode::BadMessage)?
                .clone();
            let map = self.files.lock();
            let buf = map.get(&path).ok_or(StatusCode::NoSuchFile)?;
            let off = offset as usize;
            if off >= buf.len() {
                return Err(StatusCode::Eof);
            }
            let end = (off + len as usize).min(buf.len());
            Ok(Data {
                id,
                data: buf[off..end].to_vec(),
            })
        }

        async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
            let key = String::from_utf8_lossy(handle.as_bytes()).into_owned();
            self.handles.remove(&key);
            self.dir_listed.remove(&key);
            Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: "Ok".to_owned(),
                language_tag: "en-US".to_owned(),
            })
        }
    }

    async fn spawn_test_ssh_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let host_key = random_ed25519_key().expect("host key");
        let config = Arc::new(russh::server::Config {
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![host_key],
            ..Default::default()
        });
        let mut srv = LoopbackSshServer::default();
        srv.files.lock().insert(
            "/workspace/readme.txt".to_owned(),
            b"hello-omnidesk".to_vec(),
        );
        tokio::spawn(async move {
            let _ = srv.run_on_socket(config, &listener).await;
        });
        port
    }

    #[tokio::test]
    async fn russh_pty_and_sftp_loopback_with_tofu_and_mitm_guard() {
        let port = spawn_test_ssh_server().await;
        let rogue_port = spawn_test_ssh_server().await;

        let mgr = SshSessionManager::default();
        let client_pem = generate_ed25519_private_key_pem().expect("ed25519 pem");
        let creds = SshCredentials::PrivateKeyPem {
            pem: client_pem,
            passphrase: None,
        };

        let sid = mgr
            .connect_tcp(
                "127.0.0.1",
                port,
                Some("prod-bastion:22"),
                "devops",
                &creds,
                HostKeyPolicy::TrustOnFirstUse,
                100,
                30,
            )
            .await
            .expect("ssh connect");

        assert!(
            mgr.known_hosts()
                .pinned_fingerprint("prod-bastion:22")
                .is_some()
        );

        // Rogue server presenting a different host key for the same logical host must fail!
        let mitm_err = mgr
            .connect_tcp(
                "127.0.0.1",
                rogue_port,
                Some("prod-bastion:22"),
                "devops",
                &creds,
                HostKeyPolicy::TrustOnFirstUse,
                80,
                24,
            )
            .await
            .expect_err("rogue host key must be rejected");
        assert!(matches!(mitm_err, SshClientError::HostKeyMismatch { .. }));

        // Interactive PTY shell I/O + dynamic window resize
        mgr.write_input(&sid, b"uname -a\n").expect("write pty");
        mgr.resize(&sid, 132, 42).expect("resize pty");

        let mut output = String::new();
        let mut cursor = 0;
        for _ in 0..40 {
            let (chunk, next, _) = mgr.read_output(&sid, cursor).expect("read pty");
            cursor = next;
            output.push_str(&String::from_utf8_lossy(&chunk));
            if output.contains("echo:uname -a") && output.contains("[resize:132x42]") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(output.contains("omnidesk-ssh-ready$"));
        assert!(output.contains("echo:uname -a"));
        assert!(output.contains("[resize:132x42]"));

        // Multiplexed SFTP directory listing, upload, and download over the same SSHv2 session
        let (canonical, entries) = mgr.sftp_list_dir(&sid, None).await.expect("sftp list");
        assert_eq!(canonical, "/workspace");
        assert!(
            entries
                .iter()
                .any(|e| e.name == "readme.txt" && e.size_bytes == 14)
        );

        let payload = b"uploaded-over-russh-sftp-v3";
        mgr.sftp_write_file(&sid, "/workspace/deploy.env", payload)
            .await
            .expect("sftp upload");
        let downloaded = mgr
            .sftp_read_file(&sid, "/workspace/deploy.env")
            .await
            .expect("sftp download");
        assert_eq!(downloaded, payload);

        assert!(mgr.close_session(&sid).await);
    }
}
