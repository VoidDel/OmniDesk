//! The systemd units.

use std::path::Path;

/// The folder in `/run` where the running service leaves the ID of its owner. systemd removes
/// it when the service ends.
pub const RUNTIME_DIR_NAME: &str = "omnidesk-service";

/// Quotes a word of `ExecStart`.
fn quoted(word: &str) -> String {
    let mut out = String::from("\"");
    for c in word.chars() {
        match c {
            '\\' | '"' => out.extend(['\\', c]),
            // `%` and `$` start specifiers and variables.
            '%' | '$' => out.extend([c, c]),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The unattended access service of one user.
pub fn service_unit(program: &Path, uid: u32, data_dir: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=OmniDesk unattended access\n\
         After=systemd-user-sessions.service network.target\n\n\
         [Service]\n\
         ExecStart={program} --service {uid} {data_dir}\n\
         Restart=always\n\
         RestartSec=2\n\
         KillMode=mixed\n\
         TimeoutStopSec=10\n\
         RuntimeDirectory={RUNTIME_DIR_NAME}\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n\n\
         [X-OmniDesk]\n\
         Owner={uid}\n",
        program = quoted(&program.to_string_lossy()),
        data_dir = quoted(&data_dir.to_string_lossy()),
    )
}

/// The user a unit written by [`service_unit`] belongs to.
pub fn unit_owner(unit: &str) -> Option<u32> {
    unit.lines()
        .find_map(|line| line.strip_prefix("Owner="))?
        .trim()
        .parse()
        .ok()
}

/// A unit for computers without a desktop: terminals, files and tunnels only.
pub fn headless_unit(program: &str) -> String {
    format!(
        "[Unit]\n\
         Description=OmniDesk remote access\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         ExecStart={program} --host --data-dir /var/lib/omnidesk\n\
         StateDirectory=omnidesk\n\
         StateDirectoryMode=0700\n\
         Restart=always\n\
         RestartSec=2\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        program = quoted(program),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unit_names_its_owner_and_keeps_odd_paths_intact() {
        let unit = service_unit(
            Path::new("/opt/omnidesk-service/bin/omnidesk-desktop"),
            1000,
            Path::new("/home/a b/100%/$x"),
        );
        assert!(unit.contains(
            "ExecStart=\"/opt/omnidesk-service/bin/omnidesk-desktop\" --service 1000 \
             \"/home/a b/100%%/$$x\"\n"
        ));
        assert_eq!(unit_owner(&unit), Some(1000));
        assert_eq!(unit_owner("[Unit]\n"), None);
        assert!(headless_unit("/usr/bin/omnidesk-service").contains("--host --data-dir"));
    }
}
