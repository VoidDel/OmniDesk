//! What makes a host this device: its key, passwords, settings and account. A host can hand
//! them to another one that runs under a different system account.

use crate::host_runtime::{HOST_ACCOUNT_FILE, HostRuntimePolicy};
use omnidesk_net::secret_store::{read_secret, write_secret};
use omnidesk_net::{FixedPassword, HostAccount, HostStateBundle, load_or_generate_device_identity};
use std::path::Path;

/// Reads the state of the host that uses `dir`.
pub fn collect(dir: &Path, account: HostAccount) -> Result<HostStateBundle, String> {
    let (key, _, _) = load_or_generate_device_identity(dir)?;
    let text = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
    Ok(HostStateBundle {
        identity_seed_hex: hex::encode(key.to_bytes()),
        access_code: text("access_code"),
        fixed_password: FixedPassword::load(dir)?,
        totp_secret_b32: read_secret(&dir.join("totp_secret.b32"))
            .map_err(|e| e.to_string())?
            .and_then(|raw| String::from_utf8(raw).ok()),
        policy_json: text("host_policy.json"),
        account,
    })
}

/// Makes the host that uses `dir` the device described by `state`.
pub(crate) fn store(dir: &Path, state: &HostStateBundle) -> Result<(), String> {
    let seed = hex::decode(&state.identity_seed_hex).map_err(|e| e.to_string())?;
    if seed.len() != 32 {
        return Err("invalid device key".to_owned());
    }
    let write =
        |name: &str, bytes: &[u8]| write_secret(&dir.join(name), bytes).map_err(|e| e.to_string());
    write("device_ed25519", hex::encode(seed).as_bytes())?;
    FixedPassword::save(dir, state.fixed_password.as_ref())?;
    if let Some(b32) = &state.totp_secret_b32 {
        write("totp_secret.b32", b32.as_bytes())?;
    }
    if let Some(code) = &state.access_code {
        std::fs::write(dir.join("access_code"), code).map_err(|e| e.to_string())?;
    }
    if let Some(policy) = policy(state) {
        policy.save(dir);
    }
    store_account(dir, &state.account)
}

pub fn store_account(dir: &Path, account: &HostAccount) -> Result<(), String> {
    let raw = serde_json::to_vec(account).map_err(|e| e.to_string())?;
    write_secret(&dir.join(HOST_ACCOUNT_FILE), &raw).map_err(|e| e.to_string())
}

fn policy(state: &HostStateBundle) -> Option<HostRuntimePolicy> {
    serde_json::from_str(state.policy_json.as_deref()?).ok()
}

/// The part of the state a host at the login screen gets. One-time codes stay out of it: a code
/// used there would otherwise be valid again once somebody has logged in. Files, terminals and
/// forwarding stay out because that host runs as root.
#[cfg(any(unix, test))]
pub(crate) fn for_login_screen(mut state: HostStateBundle) -> HostStateBundle {
    let policy = policy(&state);
    let fixed_allowed = policy
        .as_ref()
        .is_some_and(|policy| policy.access_code_mode != "temp_only");
    if !fixed_allowed {
        state.fixed_password = None;
    }
    state.access_code = None;
    state.policy_json = policy.and_then(|mut policy| {
        "fixed_only".clone_into(&mut policy.access_code_mode);
        policy.features = omnidesk_net::HostFeatures::none();
        serde_json::to_string(&policy).ok()
    });
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(mode: &str) -> HostStateBundle {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("access_code"), "135790").unwrap();
        let fixed = FixedPassword::new("Long-Pass 1").unwrap();
        FixedPassword::save(dir.path(), Some(&fixed)).unwrap();
        let policy = format!(
            r#"{{"allowIncomingControl":true,"allowSameAccountDirect":true,
                "allowRemoteInput":true,"allowClipboardSync":true,
                "allowFileTransfer":true,"terminalAccess":"everyone",
                "localTunnelAccess":"everyone","accessCodeMode":"{mode}"}}"#
        );
        std::fs::write(dir.path().join("host_policy.json"), policy).unwrap();
        collect(dir.path(), HostAccount::default()).unwrap()
    }

    #[test]
    fn the_login_screen_takes_no_one_time_code_and_offers_only_the_desktop() {
        for (mode, fixed) in [("temp_only", false), ("temp_and_fixed", true)] {
            let before = state(mode);
            assert_eq!(before.access_code.as_deref(), Some("135790"));
            let login = for_login_screen(before);
            assert_eq!(login.access_code, None);
            assert_eq!(login.fixed_password.is_some(), fixed, "{mode}");

            let dir = tempfile::tempdir().unwrap();
            store(dir.path(), &login).unwrap();
            let stored = collect(dir.path(), HostAccount::default()).unwrap();
            assert_eq!(stored.identity_seed_hex, login.identity_seed_hex);
            let policy = policy(&stored).unwrap();
            assert_eq!(policy.access_code_mode, "fixed_only");
            assert_eq!(policy.features, omnidesk_net::HostFeatures::none());
        }
    }
}
