#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // The system service, its session agent and the elevated helpers are this same program.
    #[cfg(windows)]
    let role = omnidesk_service::win_service::run_from_args();
    #[cfg(unix)]
    let role = omnidesk_service::unix_service::run_from_args();
    if let Some(code) = role {
        std::process::exit(code);
    }
    if std::env::args().any(|a| a == "--probe-hwcodec") {
        let report = omnidesk_media::probe_hardware_acceleration();
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            println!("{json}");
        }
        return;
    }
    omnidesk_desktop_lib::run();
}
