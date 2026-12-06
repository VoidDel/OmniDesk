//! Native Linux privacy desktop curtain combining XRandR display brightness blackout (0.0 -> 1.0)
//! with optional `/dev/input/event*` `EVIOCGRAB` exclusive physical input locking when privileged.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::os::fd::AsRawFd;
use std::process::Command;
use tracing::{debug, info};

// Linux `<linux/input.h>` `_IOW('E', 0x90, int)` = `0x40044590`.
const EVIOCGRAB: libc::c_ulong = 0x4004_4590;

pub struct LinuxPrivacyCurtain {
    outputs: Vec<String>,
    grabbed_evdev: Vec<File>,
    active: bool,
}

impl LinuxPrivacyCurtain {
    pub fn engage() -> Result<Self, String> {
        let outputs = list_connected_xrandr_outputs();
        for out in &outputs {
            let _ = Command::new("xrandr")
                .args(["--output", out, "--brightness", "0"])
                .status();
        }
        let grabbed_evdev = grab_physical_evdev_devices();
        info!(
            outputs = outputs.len(),
            grabbed_evdev = grabbed_evdev.len(),
            "Linux privacy curtain engaged (XRandR brightness=0 + EVIOCGRAB)"
        );
        Ok(Self {
            outputs,
            grabbed_evdev,
            active: true,
        })
    }

    pub fn release(&mut self) {
        if !self.active {
            return;
        }
        for file in self.grabbed_evdev.drain(..) {
            unsafe {
                let _ = libc::ioctl(file.as_raw_fd(), EVIOCGRAB as _, 0 as libc::c_int);
            }
        }
        for out in &self.outputs {
            let _ = Command::new("xrandr")
                .args(["--output", out, "--brightness", "1"])
                .status();
        }
        self.active = false;
        info!("Linux privacy curtain released (XRandR brightness=1 + EVIOCGRAB released)");
    }
}

impl Drop for LinuxPrivacyCurtain {
    fn drop(&mut self) {
        self.release();
    }
}

fn list_connected_xrandr_outputs() -> Vec<String> {
    let Ok(out) = Command::new("xrandr").arg("--query").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts.next()?;
            let state = parts.next()?;
            (state == "connected").then(|| name.to_owned())
        })
        .collect()
}

fn grab_physical_evdev_devices() -> Vec<File> {
    let mut grabbed = Vec::new();
    let Ok(dir) = std::fs::read_dir("/dev/input") else {
        return grabbed;
    };
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if !s.starts_with("event") {
            continue;
        }
        if let Ok(file) = File::open(entry.path()) {
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), EVIOCGRAB as _, 1 as libc::c_int) };
            if rc == 0 {
                debug!(device = %entry.path().display(), "Acquired EVIOCGRAB lock on input device");
                grabbed.push(file);
            }
        }
    }
    grabbed
}
