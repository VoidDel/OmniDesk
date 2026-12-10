//! User accounts, and starting programs as one of them.

use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::Command;

pub struct User {
    pub uid: u32,
    gid: u32,
    pub name: String,
    pub home: PathBuf,
    shell: String,
}

impl User {
    pub fn by_id(uid: u32) -> Result<Self, String> {
        let mut buffer = vec![0u8; 16 * 1024];
        let mut found = std::ptr::null_mut();
        // SAFETY: `entry` is plain data that the call fills in. Its strings point into `buffer`,
        // which outlives their use here.
        unsafe {
            let mut entry: libc::passwd = std::mem::zeroed();
            let status = libc::getpwuid_r(
                uid,
                &mut entry,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            );
            if status != 0 || found.is_null() {
                return Err(format!("no user with ID {uid}"));
            }
            let text = |text: *const libc::c_char| CStr::from_ptr(text).to_string_lossy();
            Ok(Self {
                uid,
                gid: entry.pw_gid,
                name: text(entry.pw_name).into_owned(),
                home: PathBuf::from(OsStr::from_bytes(CStr::from_ptr(entry.pw_dir).to_bytes())),
                shell: text(entry.pw_shell).into_owned(),
            })
        }
    }

    /// All groups of the user. Membership in `input` or `video`, for example, decides what a
    /// Linux desktop program can do.
    #[cfg(target_os = "linux")]
    fn groups(&self) -> Vec<libc::gid_t> {
        let Ok(name) = std::ffi::CString::new(self.name.as_str()) else {
            return vec![self.gid];
        };
        let mut groups = vec![self.gid; 256];
        let mut count = groups.len() as libc::c_int;
        // SAFETY: `count` is the size of `groups`, which the call does not exceed.
        let status =
            unsafe { libc::getgrouplist(name.as_ptr(), self.gid, groups.as_mut_ptr(), &mut count) };
        if status < 0 {
            return vec![self.gid];
        }
        groups.truncate(usize::try_from(count).unwrap_or(1).max(1));
        groups
    }

    #[cfg(not(target_os = "linux"))]
    fn groups(&self) -> Vec<libc::gid_t> {
        vec![self.gid]
    }

    /// Makes `command` run as this user. Only root can do that.
    pub fn run_as(&self, command: &mut Command) {
        let (uid, gid, groups) = (self.uid, self.gid, self.groups());
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            command.pre_exec(move || {
                if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0
                    || libc::setgid(gid) != 0
                    || libc::setuid(uid) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
            .env("HOME", &self.home)
            .env("USER", &self.name)
            .env("LOGNAME", &self.name)
            .env("SHELL", &self.shell);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_current_user_is_found() {
        // SAFETY: always succeeds and has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let user = User::by_id(uid).unwrap();
        assert!(!user.name.is_empty());
        assert!(user.home.is_absolute());
        assert!(user.groups().contains(&user.gid));
        assert!(User::by_id(u32::MAX - 7).is_err());
    }
}
