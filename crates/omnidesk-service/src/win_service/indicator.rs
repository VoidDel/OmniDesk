//! Nobody is controlled without seeing it: while a controller is connected and the desktop app
//! is not running, the agent starts the app in the background as the logged-in user. The app
//! then shows the connection card and any request for consent.

use super::ARG_BACKGROUND;
use super::process::{TokenProcess, agent_user_token};
use crate::host_runtime::HostRuntimeState;
use parking_lot::Mutex;
use std::time::{Duration, Instant};

/// The app asks for the status every 1.5 s.
const APP_GONE_AFTER: Duration = Duration::from_secs(6);
/// Between two attempts to start it.
const RETRY_AFTER: Duration = Duration::from_secs(60);

static LAST_ASKED: Mutex<Option<Instant>> = Mutex::new(None);

/// Call when somebody asked for the status.
pub fn app_asked() {
    *LAST_ASKED.lock() = Some(Instant::now());
}

fn elapsed_at_least(since: Option<Instant>, now: Instant, span: Duration) -> bool {
    since.is_none_or(|at| now.duration_since(at) >= span)
}

/// Runs until dropped.
pub async fn watch(runtime: &HostRuntimeState) {
    let started = Instant::now();
    let mut last_try = None;
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let now = Instant::now();
        // Right after a restart the app had no chance to ask yet.
        if !runtime.needs_attention()
            || now.duration_since(started) < APP_GONE_AFTER
            || !elapsed_at_least(*LAST_ASKED.lock(), now, APP_GONE_AFTER)
            || !elapsed_at_least(last_try, now, RETRY_AFTER)
        {
            continue;
        }
        // Nobody is logged in: the login screen shows no windows of ours.
        let Ok(user) = agent_user_token() else {
            continue;
        };
        last_try = Some(now);
        match std::env::current_exe()
            .map_err(|e| e.to_string())
            .and_then(|exe| TokenProcess::spawn(&user, &exe, &[ARG_BACKGROUND]))
        {
            Ok(_) => tracing::info!("Started the desktop app to show the connection"),
            Err(e) => tracing::warn!(error = %e, "Cannot show the connection to the user"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_app_counts_as_gone_after_a_few_missed_polls() {
        let now = Instant::now();
        assert!(elapsed_at_least(None, now, APP_GONE_AFTER));
        assert!(!elapsed_at_least(Some(now), now, APP_GONE_AFTER));
        let later = now + APP_GONE_AFTER;
        assert!(elapsed_at_least(Some(now), later, APP_GONE_AFTER));
    }
}
