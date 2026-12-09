#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::args().any(|a| a == "--probe-hwcodec") {
        let report = omnidesk_media::probe_hardware_acceleration();
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            println!("{json}");
        }
        return;
    }
    omnidesk_desktop_lib::run();
}
