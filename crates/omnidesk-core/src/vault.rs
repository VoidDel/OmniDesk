//! Zero-knowledge encrypted Address Book Vault (`Argon2id` + `AES-256-GCM`) for Desk, RDP, and SSH hosts.

use omnidesk_crypto::{open_vault_blob, seal_vault_blob};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultProtocol {
    Desk,
    Rdp,
    Ssh,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultEntry {
    #[serde(default)]
    pub id: String,
    pub alias: String,
    pub protocol: VaultProtocol,
    /// 9-digit OmniDesk ID or hostname/IP.
    pub target: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
}

#[derive(Default)]
pub struct AddressBookVault {
    entries: RwLock<Vec<VaultEntry>>,
}

impl AddressBookVault {
    pub fn new(initial: Vec<VaultEntry>) -> Self {
        Self {
            entries: RwLock::new(initial),
        }
    }

    pub fn list(&self) -> Vec<VaultEntry> {
        self.entries.read().clone()
    }

    pub fn upsert(&self, entry: VaultEntry) -> Vec<VaultEntry> {
        let mut guard = self.entries.write();
        if let Some(existing) = guard.iter_mut().find(|e| e.id == entry.id) {
            *existing = entry;
        } else {
            guard.push(entry);
        }
        guard.clone()
    }

    pub fn remove(&self, id: &str) -> Vec<VaultEntry> {
        let mut guard = self.entries.write();
        guard.retain(|e| e.id != id);
        guard.clone()
    }

    pub fn seal_encrypted(&self, master_password: &str) -> Result<Vec<u8>, String> {
        let json = serde_json::to_vec(&*self.entries.read()).map_err(|e| e.to_string())?;
        seal_vault_blob(master_password, &json).map_err(|e| e.to_string())
    }

    pub fn unlock_encrypted(master_password: &str, encrypted_bytes: &[u8]) -> Result<Self, String> {
        let plain = open_vault_blob(master_password, encrypted_bytes).map_err(|e| e.to_string())?;
        let entries: Vec<VaultEntry> = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
        Ok(Self::new(entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_book_seals_and_unlocks_zero_knowledge_blob() {
        let vault = AddressBookVault::new(vec![VaultEntry {
            id: "v1".to_owned(),
            alias: "Build Cluster".to_owned(),
            protocol: VaultProtocol::Ssh,
            target: "10.0.10.12".to_owned(),
            port: 22,
            username: "devops".to_owned(),
            password: String::new(),
            private_key: String::new(),
            tags: vec!["prod".to_owned()],
            favorite: true,
        }]);
        let blob = vault
            .seal_encrypted("master-passphrase-2026")
            .expect("seal");
        assert!(!String::from_utf8_lossy(&blob).contains("Build Cluster"));
        assert!(AddressBookVault::unlock_encrypted("wrong-pass", &blob).is_err());

        let unlocked =
            AddressBookVault::unlock_encrypted("master-passphrase-2026", &blob).expect("unlock");
        assert_eq!(unlocked.list().len(), 1);
        assert_eq!(unlocked.list()[0].alias, "Build Cluster");
    }
}
