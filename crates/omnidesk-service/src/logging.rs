//! Daily log files shared by the desktop app and the service.

use std::path::Path;
use tracing_subscriber::{EnvFilter, Layer as _, layer::SubscriberExt as _};

const KEEP_DAYS: usize = 7;
/// Our own crates at `info`, dependencies only when something is wrong.
const DEFAULT_FILTER: &str = "warn,omnidesk_core=info,omnidesk_crypto=info,omnidesk_desktop=info,\
omnidesk_desktop_lib=info,omnidesk_fs=info,omnidesk_input=info,omnidesk_media=info,\
omnidesk_net=info,omnidesk_privacy=info,omnidesk_rdp=info,omnidesk_service=info,omnidesk_ssh=info";

fn filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_FILTER))
}

/// Logs to `<dir>/<name>.<date>.log` and to the console, keeps the last seven files, and records
/// panics. `RUST_LOG` overrides the level. Without a writable directory only the console is used.
pub fn init(dir: &Path, name: &str) {
    let file = std::fs::create_dir_all(dir)
        .map_err(|e| e.to_string())
        .and_then(|()| {
            // Lines are written directly: a background writer would lose the last ones when the
            // process exits or crashes, which are the ones that matter.
            tracing_appender::rolling::Builder::new()
                .rotation(tracing_appender::rolling::Rotation::DAILY)
                .filename_prefix(name)
                .filename_suffix("log")
                .max_log_files(KEEP_DAYS)
                .build(dir)
                .map_err(|e| e.to_string())
        });
    let (file_layer, file_error) = match file {
        Ok(writer) => (
            Some(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(std::sync::Mutex::new(writer))
                    .with_filter(filter()),
            ),
            None,
        ),
        Err(e) => (None, Some(e)),
    };
    let subscriber = tracing_subscriber::registry().with(file_layer).with(
        tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_filter(filter()),
    );
    if tracing::subscriber::set_global_default(subscriber).is_err() {
        return;
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        tracing::error!(
            backtrace = %std::backtrace::Backtrace::force_capture(),
            "Panic: {info}"
        );
        previous(info);
    }));
    if let Some(e) = file_error {
        tracing::warn!(dir = %dir.display(), error = %e, "Cannot write log files");
    }
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
        "{name} started"
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn events_and_panics_reach_the_log_file() {
        let dir = tempfile::tempdir().unwrap();
        super::init(dir.path(), "test");
        tracing::info!("hello from the test");
        let _ = std::thread::spawn(|| panic!("boom")).join();
        let file = std::fs::read_dir(dir.path()).unwrap().next().unwrap();
        let text = std::fs::read_to_string(file.unwrap().path()).unwrap();
        assert!(text.contains("hello from the test"));
        assert!(text.contains("Panic: ") && text.contains("boom"));
    }
}
