use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;

/// Allowlist of known CI/bot email addresses that should not trigger
/// author/committer mismatch signals.
#[derive(Debug, Default)]
pub struct CIAllowlist {
    emails: HashSet<String>,
}

impl CIAllowlist {
    /// Create an allowlist with default CI/bot emails.
    pub fn with_defaults() -> Self {
        let emails = [
            "noreply@github.com",
            "github-actions[bot]@users.noreply.github.com",
            "dependabot[bot]@users.noreply.github.com",
            "renovate[bot]@renovatebot.com",
        ]
        .into_iter()
        .map(|s| s.to_lowercase())
        .collect();

        Self { emails }
    }

    /// Extend the allowlist with emails from a file (one per line).
    pub fn extend_from_path(&mut self, path: &str) -> Result<()> {
        let contents = fs::read_to_string(path)
            .with_context(|| format!("failed to read CI allowlist file: {path}"))?;

        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            self.emails.insert(trimmed.to_lowercase());
        }

        Ok(())
    }

    /// Check if an email belongs to a known CI/bot account (case-insensitive).
    pub fn is_ci_bot(&self, email: &str) -> bool {
        self.emails.contains(&email.to_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn with_defaults_includes_common_bots() {
        let allowlist = CIAllowlist::with_defaults();
        assert!(allowlist.is_ci_bot("noreply@github.com"));
        assert!(allowlist.is_ci_bot("github-actions[bot]@users.noreply.github.com"));
        assert!(allowlist.is_ci_bot("dependabot[bot]@users.noreply.github.com"));
        assert!(allowlist.is_ci_bot("renovate[bot]@renovatebot.com"));
        assert!(!allowlist.is_ci_bot("user@example.com"));
    }

    #[test]
    fn is_ci_bot_is_case_insensitive() {
        let allowlist = CIAllowlist::with_defaults();
        assert!(allowlist.is_ci_bot("NOREPLY@GITHUB.COM"));
        assert!(allowlist.is_ci_bot("Noreply@GitHub.com"));
    }

    #[test]
    fn extend_from_path_loads_custom_bots() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "ci-allowlist-test-{}-{nonce}.txt",
            std::process::id()
        ));
        let mut file = fs::File::create(&path).unwrap();
        writeln!(
            file,
            "# Custom bots\ncustom-bot@example.com\n\nother-bot@example.com"
        )
        .unwrap();

        let mut allowlist = CIAllowlist::with_defaults();
        allowlist.extend_from_path(path.to_str().unwrap()).unwrap();

        assert!(allowlist.is_ci_bot("custom-bot@example.com"));
        assert!(allowlist.is_ci_bot("other-bot@example.com"));
        // Original defaults still work
        assert!(allowlist.is_ci_bot("noreply@github.com"));

        let _ = fs::remove_file(&path);
    }
}
