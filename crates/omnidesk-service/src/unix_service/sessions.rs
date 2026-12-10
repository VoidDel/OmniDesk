//! Reads what `loginctl` and `/proc` tell about desktop sessions.

/// A session as `loginctl show-session` describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub uid: u32,
    /// `x11`, `wayland`, `tty`, ...
    pub kind: String,
    /// `user`, `greeter`, ...
    class: String,
}

/// Which agent belongs to a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Desktop {
    /// The service owner's desktop, locked or not.
    Owner,
    LoginScreen,
}

impl Session {
    /// Parses the `Name=value` lines of `loginctl show-session`.
    pub fn parse(id: &str, text: &str) -> Option<Self> {
        let field = |name: &str| {
            text.lines()
                .filter_map(|line| line.split_once('='))
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.trim())
        };
        Some(Self {
            id: id.to_owned(),
            uid: field("User")?.parse().ok()?,
            kind: field("Type")?.to_owned(),
            class: field("Class")?.to_owned(),
        })
    }

    /// `None` when the session is not to be shown, or cannot be: a text console, somebody
    /// else's desktop, or a login screen running on Wayland, which lets no other program see it.
    pub fn desktop(&self, owner: u32) -> Option<Desktop> {
        match (self.class.as_str(), self.kind.as_str()) {
            ("user", "x11" | "wayland") if self.uid == owner => Some(Desktop::Owner),
            ("greeter", "x11") => Some(Desktop::LoginScreen),
            _ => None,
        }
    }

    pub fn is_wayland_login_screen(&self) -> bool {
        self.class == "greeter" && self.kind == "wayland"
    }
}

/// What the agent takes over from the programs of a session.
const PASSED_ON: [&str; 13] = [
    "DISPLAY",
    "XAUTHORITY",
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "XDG_CURRENT_DESKTOP",
    "XDG_DATA_DIRS",
    "LANG",
    "LC_ALL",
    "PULSE_SERVER",
    "SWAYSOCK",
    "HYPRLAND_INSTANCE_SIGNATURE",
    "PATH",
];

pub type Environment = Vec<(String, String)>;

/// A process of the user whose session is wanted.
pub struct Candidate {
    /// `/proc/<pid>/cgroup`
    pub cgroup: String,
    /// `/proc/<pid>/environ`
    pub environ: Vec<u8>,
}

/// Finds the environment that lets a program open the session's desktop. Some programs of the
/// same user may belong to another session, such as an SSH login with X forwarding.
pub fn desktop_environment(
    session: &Session,
    candidates: impl IntoIterator<Item = Candidate>,
) -> Option<Environment> {
    let scope = format!("session-{}.scope", session.id);
    let mut best: Option<(u8, Environment)> = None;
    for candidate in candidates {
        let vars = parse_environ(&candidate.environ);
        let get = |name: &str| {
            vars.iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        let usable = match session.kind.as_str() {
            "wayland" => get("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()),
            // A forwarded display is called `localhost:10.0`.
            _ => get("DISPLAY").is_some_and(|v| v.starts_with(':')),
        };
        let own_id = get("XDG_SESSION_ID");
        if !usable || own_id.is_some_and(|id| id != session.id) {
            continue;
        }
        let score = u8::from(candidate.cgroup.contains(&scope)) * 4
            + u8::from(own_id.is_some()) * 2
            + u8::from(get("XAUTHORITY").is_some());
        if best.as_ref().is_none_or(|(top, _)| score > *top) {
            let passed = vars
                .into_iter()
                .filter(|(key, _)| PASSED_ON.contains(&key.as_str()))
                .collect();
            best = Some((score, passed));
        }
    }
    best.map(|(_, vars)| vars)
}

fn parse_environ(raw: &[u8]) -> Environment {
    raw.split(|byte| *byte == 0)
        .filter_map(|entry| {
            let (key, value) = std::str::from_utf8(entry).ok()?.split_once('=')?;
            Some((key.to_owned(), value.to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(kind: &str, class: &str, uid: u32) -> Session {
        let text = format!("User={uid}\nType={kind}\nClass={class}\n");
        Session::parse("3", &text).unwrap()
    }

    #[test]
    fn only_the_owner_and_the_login_screen_are_shown() {
        let shown = |kind, class, uid| session(kind, class, uid).desktop(1000);
        assert_eq!(shown("x11", "user", 1000), Some(Desktop::Owner));
        assert_eq!(shown("wayland", "user", 1000), Some(Desktop::Owner));
        assert_eq!(shown("x11", "greeter", 120), Some(Desktop::LoginScreen));
        assert_eq!(shown("x11", "user", 1001), None);
        assert_eq!(shown("tty", "user", 1000), None);
        assert_eq!(shown("wayland", "greeter", 120), None);
        assert!(session("wayland", "greeter", 120).is_wayland_login_screen());
        assert_eq!(Session::parse("3", "User=\nType=x11\n"), None);
    }

    fn candidate(cgroup: &str, vars: &[&str]) -> Candidate {
        Candidate {
            cgroup: cgroup.to_owned(),
            environ: vars.join("\0").into_bytes(),
        }
    }

    #[test]
    fn the_desktop_is_found_among_the_processes_of_a_user() {
        let own_scope = "0::/user.slice/session-3.scope";
        let found = desktop_environment(
            &session("x11", "user", 1000),
            [
                candidate(
                    "0::/user.slice/session-9.scope",
                    &["DISPLAY=:7", "XDG_SESSION_ID=9"],
                ),
                candidate(own_scope, &["HOME=/home/a"]),
                candidate("0::/user.slice/ssh", &["DISPLAY=localhost:10.0"]),
                candidate("0::/user.slice/app.slice", &["DISPLAY=:1"]),
                candidate(
                    own_scope,
                    &["DISPLAY=:0", "XAUTHORITY=/run/x", "LD_PRELOAD=/tmp/a.so"],
                ),
            ],
        );
        let expected = [("DISPLAY", ":0"), ("XAUTHORITY", "/run/x")]
            .map(|(key, value)| (key.to_owned(), value.to_owned()));
        assert_eq!(found, Some(expected.to_vec()));

        let only_x = candidate(own_scope, &["DISPLAY=:0"]);
        let wayland = session("wayland", "user", 1000);
        assert_eq!(desktop_environment(&wayland, [only_x]), None);
    }
}
