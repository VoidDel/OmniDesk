//! Cross-platform keyboard, mouse, and touch input injection.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KeyboardMode {
    #[default]
    Auto,
    Map,
    Translate,
    Legacy,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_keyboard_mode_is_auto() {
        assert_eq!(KeyboardMode::default(), KeyboardMode::Auto);
    }
}
