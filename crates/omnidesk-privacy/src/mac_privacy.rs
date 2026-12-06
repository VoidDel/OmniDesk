//! Native macOS privacy desktop curtain via CoreGraphics display gamma table zeroing
//! (`CGSetDisplayTransferByTable`) and cursor hiding (`CGDisplayHideCursor`), with guaranteed
//! ColorSync gamma restoration on release or `Drop`.

#![cfg(target_os = "macos")]

use tracing::{info, warn};

type CGDirectDisplayID = u32;
type CGError = i32;

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut CGDirectDisplayID,
        display_count: *mut u32,
    ) -> CGError;
    fn CGSetDisplayTransferByTable(
        display: CGDirectDisplayID,
        table_size: u32,
        red_table: *const f32,
        green_table: *const f32,
        blue_table: *const f32,
    ) -> CGError;
    fn CGDisplayRestoreColorSyncSettings();
    fn CGDisplayHideCursor(display: CGDirectDisplayID) -> CGError;
    fn CGDisplayShowCursor(display: CGDirectDisplayID) -> CGError;
}

pub struct MacPrivacyCurtain {
    displays: Vec<CGDirectDisplayID>,
    active: bool,
}

impl MacPrivacyCurtain {
    pub fn engage() -> Result<Self, String> {
        let mut ids = [0u32; 16];
        let mut count = 0u32;
        let err = unsafe { CGGetActiveDisplayList(16, ids.as_mut_ptr(), &mut count) };
        if err != 0 || count == 0 {
            return Err(format!("CGGetActiveDisplayList failed (err={err})"));
        }
        let active_ids = ids[..(count as usize).min(16)].to_vec();
        let zero_table = [0.0f32; 2];
        for &d in &active_ids {
            let e = unsafe {
                CGSetDisplayTransferByTable(
                    d,
                    2,
                    zero_table.as_ptr(),
                    zero_table.as_ptr(),
                    zero_table.as_ptr(),
                )
            };
            if e != 0 {
                warn!(display = d, err = e, "CGSetDisplayTransferByTable failed");
            }
            let _ = unsafe { CGDisplayHideCursor(d) };
        }
        info!(
            displays = active_ids.len(),
            "macOS privacy curtain engaged via CoreGraphics gamma blackout"
        );
        Ok(Self {
            displays: active_ids,
            active: true,
        })
    }

    pub fn release(&mut self) {
        if !self.active {
            return;
        }
        unsafe {
            CGDisplayRestoreColorSyncSettings();
            for &d in &self.displays {
                let _ = CGDisplayShowCursor(d);
            }
        }
        self.active = false;
        info!("macOS privacy curtain released and ColorSync gamma restored");
    }
}

impl Drop for MacPrivacyCurtain {
    fn drop(&mut self) {
        self.release();
    }
}
