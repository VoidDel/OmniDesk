//! Windows logon-session list for the connect-time picker (same idea as RustDesk).
//!
//! Capture can only see the desktop of the session this process is running in.
//! The list tells the controller which session that is, and which other sessions exist.

use omnidesk_proto::WindowsSessionWire;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSEnumerateSessionsW, WTSFreeMemory, WTSQuerySessionInformationW,
    WTS_CONNECTSTATE_CLASS, WTS_INFO_CLASS, WTS_SESSION_INFOW, WTSActive, WTSConnected,
    WTSConnectQuery, WTSDisconnected, WTSIdle, WTSListen, WTSUserName,
};
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::core::PWSTR;

pub fn current_windows_session_id() -> u32 {
    let mut session_id = 0u32;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) };
    if ok.is_ok() { session_id } else { 0 }
}

pub fn enumerate_windows_sessions() -> Vec<WindowsSessionWire> {
    let mut raw: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    // NULL server handle is WTS_CURRENT_SERVER_HANDLE.
    let listed = unsafe { WTSEnumerateSessionsW(None, 0, 1, &mut raw, &mut count) };
    if listed.is_err() || raw.is_null() || count == 0 {
        return Vec::new();
    }
    let current = current_windows_session_id();
    let mut out = Vec::with_capacity(count as usize);
    for idx in 0..count {
        let info = unsafe { &*raw.add(idx as usize) };
        if info.State == WTSListen || info.SessionId == 0 {
            continue;
        }
        let station = pwstr_to_string(info.pWinStationName);
        let username = query_session_string(info.SessionId, WTSUserName);
        out.push(WindowsSessionWire {
            session_id: info.SessionId,
            station,
            username,
            state: state_name(info.State).to_owned(),
            is_current: info.SessionId == current,
        });
    }
    unsafe { WTSFreeMemory(raw.cast::<std::ffi::c_void>()) };
    out.sort_by_key(|s| (!s.is_current, s.session_id));
    out
}

/// Session list plus a one-line explanation of whether this process can capture.
pub fn windows_session_report() -> (Vec<WindowsSessionWire>, String) {
    let sessions = enumerate_windows_sessions();
    let current = current_windows_session_id();
    let detail = match sessions.iter().find(|s| s.session_id == current) {
        Some(s) if s.state == "disconnected" => format!(
            "OmniDesk 在会话 {}（{}，已断开）。断开的 RDP 会话没有桌面，所以现在只能看到占位图。重新连上这个 RDP，或在目标会话里启动 OmniDesk。",
            s.session_id,
            station_zh(&s.station)
        ),
        Some(s) if s.state == "active" || s.state == "connected" => format!(
            "当前会话 {} · {} · {}",
            s.session_id,
            station_zh(&s.station),
            if s.username.is_empty() {
                "无用户"
            } else {
                s.username.as_str()
            }
        ),
        Some(s) => format!(
            "会话 {}（{}）状态是 {}，当前采不到桌面。",
            s.session_id,
            station_zh(&s.station),
            state_zh(&s.state)
        ),
        None => "没有枚举到当前 Windows 会话，桌面采集不可用。".to_owned(),
    };
    (sessions, detail)
}

pub fn station_zh(station: &str) -> String {
    let lower = station.to_ascii_lowercase();
    if lower.contains("console") {
        "控制台".to_owned()
    } else if lower.contains("rdp") {
        "RDP".to_owned()
    } else if station.is_empty() {
        "会话".to_owned()
    } else {
        station.to_owned()
    }
}

/// `None` when `target` is the session this process is already in and capture can be rebound.
pub fn session_switch_refusal(target: u32) -> Option<String> {
    let current = current_windows_session_id();
    if target == current {
        return None;
    }
    let sessions = enumerate_windows_sessions();
    let picked = sessions.iter().find(|s| s.session_id == target);
    let who = match picked {
        Some(s) => {
            let user = if s.username.is_empty() {
                "无用户"
            } else {
                s.username.as_str()
            };
            format!(
                "{} · {} · {}",
                station_zh(&s.station),
                user,
                state_zh(&s.state)
            )
        }
        None => format!("会话 {target}"),
    };
    Some(format!(
        "不能从会话 {current} 采集{who}。Windows 每个登录会话的桌面是隔开的，这个进程只能采集自己所在的会话。要控制另一个会话，请在那个会话里启动 OmniDesk。"
    ))
}

pub fn state_zh(state: &str) -> &'static str {
    match state {
        "active" => "活动",
        "connected" => "已连接",
        "disconnected" => "已断开",
        "connecting" => "正在连接",
        "idle" => "空闲",
        _ => "其他",
    }
}

fn state_name(state: WTS_CONNECTSTATE_CLASS) -> &'static str {
    if state == WTSActive {
        "active"
    } else if state == WTSConnected {
        "connected"
    } else if state == WTSDisconnected {
        "disconnected"
    } else if state == WTSConnectQuery {
        "connecting"
    } else if state == WTSIdle {
        "idle"
    } else {
        "other"
    }
}

fn query_session_string(session_id: u32, class: WTS_INFO_CLASS) -> String {
    let mut buf = PWSTR::null();
    let mut bytes = 0u32;
    let ok = unsafe {
        WTSQuerySessionInformationW(None, session_id, class, &mut buf, &mut bytes)
    };
    if ok.is_err() || buf.is_null() {
        return String::new();
    }
    let text = pwstr_to_string(buf);
    unsafe { WTSFreeMemory(buf.as_ptr().cast::<std::ffi::c_void>()) };
    text
}

fn pwstr_to_string(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *p.0.add(len) != 0 {
            len += 1;
            if len > 512 {
                break;
            }
        }
        OsString::from_wide(std::slice::from_raw_parts(p.0, len))
            .to_string_lossy()
            .into_owned()
    }
}
