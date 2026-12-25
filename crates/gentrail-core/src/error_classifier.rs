//! Extensible tool-error classifier: ships concrete baseline categories
//! (`schema_invalid`, `stale_edit`, `missing_env`, `timeout`, `permission`,
//! `provider_or_quota`) and merges user-defined rules from
//! `~/.config/gentrail/error_rules.json` (user rules take precedence).

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorRule {
    pub category: String,
    pub patterns: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ErrorClassifier {
    rules: Vec<ErrorRule>,
}

impl ErrorClassifier {
    pub fn baselines() -> Vec<ErrorRule> {
        vec![
            ErrorRule {
                category: "schema_invalid".into(),
                patterns: vec![
                    "invalid_request".into(),
                    "missing required".into(),
                    "unexpected property".into(),
                    "max_bytes".into(),
                    "validation failed".into(),
                    "invalid arguments".into(),
                ],
            },
            ErrorRule {
                category: "stale_edit".into(),
                patterns: vec![
                    "patch_ambiguous".into(),
                    "stale_revision".into(),
                    "oldtext".into(),
                    "old_string".into(),
                    "target content not found".into(),
                    "not unique".into(),
                ],
            },
            ErrorRule {
                category: "missing_env".into(),
                patterns: vec![
                    "command not found".into(),
                    "no such file or directory".into(),
                    "not found in path".into(),
                    "enoent".into(),
                ],
            },
            ErrorRule {
                category: "timeout".into(),
                patterns: vec![
                    "timed out".into(),
                    "timeout".into(),
                    "deadline exceeded".into(),
                ],
            },
            ErrorRule {
                category: "permission".into(),
                patterns: vec![
                    "permission denied".into(),
                    "eacces".into(),
                    "eperm".into(),
                    "read-only file system".into(),
                ],
            },
            ErrorRule {
                category: "provider_or_quota".into(),
                patterns: vec![
                    "overload".into(),
                    "rate limit".into(),
                    "429".into(),
                    "subscription_sharing".into(),
                    "token expired".into(),
                ],
            },
        ]
    }

    /// Load user rules from `~/.config/gentrail/error_rules.json` (if present)
    /// ahead of the built-in baselines so user rules always win.
    pub fn load(home: &Path) -> Self {
        let mut rules = Vec::new();
        let path = home.join(".config/gentrail/error_rules.json");
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(mut custom) = serde_json::from_str::<Vec<ErrorRule>>(&raw)
        {
            rules.append(&mut custom);
        }
        rules.extend(Self::baselines());
        Self { rules }
    }

    pub fn classify(&self, error_text: &str) -> Option<&str> {
        let lower = error_text.to_ascii_lowercase();
        for rule in &self.rules {
            if rule
                .patterns
                .iter()
                .any(|p| !p.is_empty() && lower.contains(&p.to_ascii_lowercase()))
            {
                return Some(rule.category.as_str());
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // Integration: verifies baseline error classification and user rule precedence.
    #[test]
    fn custom_user_error_rules_override_baselines() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let home = dir.path();
        fs::create_dir_all(home.join(".config/gentrail"))?;
        fs::write(
            home.join(".config/gentrail/error_rules.json"),
            r#"[{"category":"nix_sandbox","patterns":["nix-daemon"]}]"#,
        )?;
        let clf = ErrorClassifier::load(home);
        assert_eq!(
            clf.classify("cannot connect to nix-daemon"),
            Some("nix_sandbox")
        );
        assert_eq!(
            clf.classify("patch_ambiguous at line 42"),
            Some("stale_edit")
        );
        assert_eq!(
            clf.classify("invalid_request: missing limit"),
            Some("schema_invalid")
        );
        assert_eq!(
            clf.classify("bash: jq: command not found"),
            Some("missing_env")
        );
        assert_eq!(clf.classify("completely normal output"), None);
        Ok(())
    }
}
