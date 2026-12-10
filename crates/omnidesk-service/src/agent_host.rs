//! The host runtime as a system service runs it: bound to the account stored on disk, and
//! restarted whenever that state changes.

use crate::host_runtime::{
    AgentHooks, HOST_ACCOUNT_FILE, HostDaemonConfig, run_host_daemon_with_reload,
};
use omnidesk_net::HostAccount;
use omnidesk_net::secret_store::read_secret;
use parking_lot::RwLock;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Runs until dropped. Connected controllers are told when `shutdown` turns `true`.
pub(crate) async fn run(data_dir: PathBuf, shutdown: watch::Receiver<bool>) {
    let (reload, mut changes) = watch::channel(0u64);
    loop {
        changes.borrow_and_update();
        let account = load_account(&data_dir);
        let group_hash = account
            .group_hash_hex
            .as_deref()
            .and_then(|text| hex::decode(text).ok())
            .and_then(|raw| raw.try_into().ok());
        let cfg = HostDaemonConfig {
            console_url: account.console_url.clone(),
            username: None,
            password: None,
            access_token: None,
            shared_access_token: None,
            group_hash,
            access_password: None,
            allow_control: true,
            allow_same_account_direct: true,
            auto_lock_on_disconnect: false,
            data_dir: data_dir.clone(),
            agent: Some(AgentHooks {
                #[cfg(windows)]
                pipe: omnidesk_net::WINDOWS_AGENT_PIPE.to_owned(),
                account: Arc::new(RwLock::new(account)),
                reload: reload.clone(),
                shutdown: shutdown.clone(),
            }),
        };
        let pause = match run_host_daemon_with_reload(&cfg, changes.clone()).await {
            Ok(()) => Duration::from_millis(200),
            Err(e) => {
                tracing::warn!(error = %e, "Host runtime ended; restarting");
                Duration::from_secs(5)
            }
        };
        tokio::time::sleep(pause).await;
    }
}

pub(crate) fn load_account(data_dir: &Path) -> HostAccount {
    match read_secret(&data_dir.join(HOST_ACCOUNT_FILE)) {
        Ok(Some(raw)) => serde_json::from_slice(&raw).unwrap_or_else(|e| {
            tracing::error!(error = %e, "The stored account is damaged");
            HostAccount::default()
        }),
        Ok(None) => HostAccount::default(),
        Err(e) => {
            tracing::error!(error = %e, "The stored account cannot be read");
            HostAccount::default()
        }
    }
}
