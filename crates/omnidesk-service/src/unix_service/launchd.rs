//! The launchd property list, and the AppleScript that asks for an administrator password.

use std::path::Path;

pub const LABEL: &str = "app.omnidesk.agent";

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Starts the session agent at the login screen and in every desktop session. The agent itself
/// leaves the sessions of other users; a successful exit is final.
pub fn agent_plist(program: &Path, uid: u32, data_dir: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{program}</string>
    <string>--agent</string>
    <string>{uid}</string>
    <string>{data_dir}</string>
  </array>
  <key>LimitLoadToSessionType</key>
  <array>
    <string>Aqua</string>
    <string>LoginWindow</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
"#,
        program = escaped(&program.to_string_lossy()),
        data_dir = escaped(&data_dir.to_string_lossy()),
    )
}

/// The user a list written by [`agent_plist`] belongs to.
pub fn plist_owner(plist: &str) -> Option<u32> {
    let (_, rest) = plist.split_once("<string>--agent</string>")?;
    let (_, rest) = rest.split_once("<string>")?;
    rest.split_once("</string>")?.0.parse().ok()
}

/// Runs a command after asking for an administrator password.
pub fn elevated_script(words: &[&str]) -> String {
    let command: Vec<String> = words
        .iter()
        .map(|word| format!("'{}'", word.replace('\'', r"'\''")))
        .collect();
    let command = command.join(" ").replace('\\', r"\\").replace('"', "\\\"");
    format!("do shell script \"{command}\" with administrator privileges")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_names_its_owner() {
        let plist = agent_plist(
            Path::new("/Library/Application Support/OmniDesk/OmniDesk.app/Contents/MacOS/omnidesk"),
            501,
            Path::new("/Users/a&b/Library"),
        );
        assert_eq!(plist_owner(&plist), Some(501));
        assert!(plist.contains("<string>/Users/a&amp;b/Library</string>"));
        assert!(plist.contains("LoginWindow") && plist.contains("Aqua"));
        assert_eq!(plist_owner("<plist/>"), None);
    }

    #[test]
    fn elevated_commands_are_quoted_for_the_shell_and_applescript() {
        assert_eq!(
            elevated_script(&["/A B/c", "it's", "\"x\""]),
            r#"do shell script "'/A B/c' 'it'\\''s' '\"x\"'" with administrator privileges"#
        );
    }
}
