//! Controlled-side privacy desktop shield and local input lock across Windows, macOS, and Linux.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyState {
    #[default]
    Inactive,
    Active {
        owner_session_id: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_starts_inactive() {
        assert_eq!(PrivacyState::default(), PrivacyState::Inactive);
    }
}
