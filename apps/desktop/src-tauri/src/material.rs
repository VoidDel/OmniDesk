//! Window materials (Windows 11 Mica/Acrylic and macOS Sidebar Vibrancy), matching OmniZip & Omni Download.

use tauri::{
    AppHandle, Manager, WebviewWindowBuilder,
    utils::config::WindowEffectsConfig,
    window::{Color, Effect, EffectsBuilder},
};

use crate::settings::Settings;

pub fn supported() -> bool {
    cfg!(any(windows, target_os = "macos"))
}

pub fn effects(settings: &Settings) -> Option<WindowEffectsConfig> {
    if !settings.appearance.material || !supported() {
        return None;
    }
    let effect = if cfg!(target_os = "macos") {
        Effect::Sidebar
    } else {
        match settings.appearance.material_kind.as_str() {
            "mica-alt" => Effect::Tabbed,
            "acrylic" => Effect::Acrylic,
            _ => Effect::Mica,
        }
    };
    Some(EffectsBuilder::new().effect(effect).build())
}

pub fn prepare<'a>(
    b: WebviewWindowBuilder<'a, tauri::Wry, AppHandle>,
    settings: &Settings,
) -> WebviewWindowBuilder<'a, tauri::Wry, AppHandle> {
    if !supported() {
        return b;
    }
    #[cfg(windows)]
    let b = b.transparent(true);
    let b = b.background_color(Color(0, 0, 0, 0));
    match effects(settings) {
        Some(fx) => b.effects(fx),
        None => b,
    }
}

/// Re-applies the material after a settings change, to the main window only: it is the one
/// window built for it (see [`prepare`]). Others are opaque or deliberately transparent, such as
/// the controlled-side card, where a backdrop would paint a grey box around the card.
pub fn apply(app: &AppHandle, settings: &Settings) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.set_effects(effects(settings));
    }
}
