use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::{Context, Result};
use glob::Pattern;

/// Categories of sensitive files with their base weights.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SensitiveCategory {
    CiCd,
    Credentials,
    BuildScript,
    Dependency,
    /// Files an editor runs when a folder is opened, such as VS Code tasks.
    EditorTask,
}

/// One counter per category, indexed by `SensitiveCategory::index`.
pub type CategoryCounts = [u64; SensitiveCategory::COUNT];

impl SensitiveCategory {
    pub const COUNT: usize = 5;

    pub const ALL: [SensitiveCategory; Self::COUNT] = [
        SensitiveCategory::CiCd,
        SensitiveCategory::Credentials,
        SensitiveCategory::BuildScript,
        SensitiveCategory::Dependency,
        SensitiveCategory::EditorTask,
    ];

    pub fn index(self) -> usize {
        match self {
            SensitiveCategory::CiCd => 0,
            SensitiveCategory::Credentials => 1,
            SensitiveCategory::BuildScript => 2,
            SensitiveCategory::Dependency => 3,
            SensitiveCategory::EditorTask => 4,
        }
    }

    /// Base weight for the category.
    pub fn base_weight(self) -> f64 {
        match self {
            SensitiveCategory::CiCd => 1.0,
            SensitiveCategory::Credentials => 1.0,
            SensitiveCategory::BuildScript => 1.0,
            SensitiveCategory::Dependency => 0.5,
            SensitiveCategory::EditorTask => 1.0,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            SensitiveCategory::CiCd => "ci_cd",
            SensitiveCategory::Credentials => "credentials",
            SensitiveCategory::BuildScript => "build_script",
            SensitiveCategory::Dependency => "dependency",
            SensitiveCategory::EditorTask => "editor_task",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|category| category.name() == name)
    }
}

/// A sensitive path pattern with its compiled glob and category.
#[derive(Debug, Clone)]
pub struct SensitivePattern {
    pub pattern: Pattern,
    pub raw: String,
    pub category: SensitiveCategory,
}

impl SensitivePattern {
    pub fn new(raw: &str, category: SensitiveCategory) -> Result<Self> {
        let pattern =
            Pattern::new(raw).with_context(|| format!("invalid glob pattern: {}", raw))?;
        Ok(Self {
            pattern,
            raw: raw.to_string(),
            category,
        })
    }
}

/// A match result containing the file path, pattern that matched, and category.
#[derive(Debug, Clone)]
pub struct SensitiveMatch {
    pub path: String,
    pub pattern: String,
    pub category: SensitiveCategory,
}

/// Default sensitive patterns. A pattern is tried against the whole path and
/// against the file name, and `*` also matches `/`.
pub const DEFAULT_PATTERNS: &[(SensitiveCategory, &[&str])] = &[
    // What runs in CI, including reusable action definitions.
    (
        SensitiveCategory::CiCd,
        &[
            ".github/workflows/*",
            ".github/actions/*",
            "action.yml",
            "action.yaml",
            ".gitlab-ci.yml",
            "Jenkinsfile",
            ".circleci/*",
            ".travis.yml",
        ],
    ),
    // What gets downloaded.
    (
        SensitiveCategory::Dependency,
        &[
            "package.json",
            "Cargo.toml",
            "requirements.txt",
            "go.mod",
            "*.lock",
        ],
    ),
    (
        SensitiveCategory::Credentials,
        &["*.pem", "*.key", ".env*", "*secret*", "*credential*"],
    ),
    // What runs on a developer's or a packager's machine at build time.
    (
        SensitiveCategory::BuildScript,
        &[
            "Makefile",
            "Makefile.am",
            "build.sh",
            "Dockerfile",
            "docker-compose.yml",
            "configure.ac",
            "*.m4",
            "CMakeLists.txt",
            "*.cmake",
            "meson.build",
            "build.gradle",
            "build.gradle.kts",
            "pom.xml",
            "build.xml",
            "setup.py",
            "build.rs",
            "*.config.js",
            "*.config.cjs",
            "*.config.mjs",
            "*.config.ts",
        ],
    ),
    // What an editor runs when the folder is opened. Any folder of a
    // repository can be the one opened, so the nested form counts too.
    (
        SensitiveCategory::EditorTask,
        &[".vscode/tasks.json", "*/.vscode/tasks.json"],
    ),
];

/// Configuration for detecting sensitive file paths.
#[derive(Debug, Clone, Default)]
pub struct SensitivePathConfig {
    patterns: Vec<SensitivePattern>,
}

impl SensitivePathConfig {
    /// Create a new empty config.
    pub fn new() -> Self {
        Self { patterns: vec![] }
    }

    /// Create a config with default patterns for common sensitive files.
    pub fn with_defaults() -> Self {
        let mut config = Self::new();
        for (category, patterns) in DEFAULT_PATTERNS {
            for raw in *patterns {
                if let Ok(pattern) = SensitivePattern::new(raw, *category) {
                    config.patterns.push(pattern);
                }
            }
        }
        config
    }

    /// Extend the config with patterns from a file.
    /// Each line should be in the format: `pattern:category`
    /// where category is one of: ci_cd, credentials, build_script, dependency, editor_task
    /// Lines starting with '#' are ignored.
    pub fn extend_from_path(&mut self, path: &str) -> Result<()> {
        let file = fs::File::open(path)
            .with_context(|| format!("failed to open sensitive paths file: {}", path))?;
        let reader = BufReader::new(file);

        for (line_num, line) in reader.lines().enumerate() {
            let line = line.with_context(|| format!("failed to read line {}", line_num + 1))?;
            let line = line.trim();

            // Skip empty lines and comments
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // Parse "pattern:category" format
            let parts: Vec<&str> = line.splitn(2, ':').collect();
            if parts.len() != 2 {
                anyhow::bail!(
                    "invalid line {} in {}: expected 'pattern:category' format",
                    line_num + 1,
                    path
                );
            }

            let pattern_str = parts[0].trim();
            let category_str = parts[1].trim();

            let Some(category) = SensitiveCategory::from_name(category_str) else {
                anyhow::bail!(
                    "invalid category '{}' on line {} in {}: expected ci_cd, credentials, build_script, dependency, or editor_task",
                    category_str,
                    line_num + 1,
                    path
                );
            };

            let pattern = SensitivePattern::new(pattern_str, category)
                .with_context(|| format!("line {} in {}", line_num + 1, path))?;
            self.patterns.push(pattern);
        }

        Ok(())
    }

    /// Check if a file path matches any sensitive pattern.
    pub fn matches(&self, file_path: &str) -> bool {
        let file_name = Path::new(file_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(file_path);

        for pattern in &self.patterns {
            // Try matching against full path first, then just filename
            if pattern.pattern.matches(file_path) || pattern.pattern.matches(file_name) {
                return true;
            }
        }
        false
    }

    /// Find all sensitive matches for a file path.
    pub fn find_matches(&self, file_path: &str) -> Vec<SensitiveMatch> {
        let file_name = Path::new(file_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(file_path);

        let mut matches = Vec::new();
        for pattern in &self.patterns {
            if pattern.pattern.matches(file_path) || pattern.pattern.matches(file_name) {
                matches.push(SensitiveMatch {
                    path: file_path.to_string(),
                    pattern: pattern.raw.clone(),
                    category: pattern.category,
                });
            }
        }
        matches
    }

    /// Which categories a set of file paths touches.
    pub fn categories_touched<'a, I>(&self, paths: I) -> [bool; SensitiveCategory::COUNT]
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut touched = [false; SensitiveCategory::COUNT];
        for file_path in paths {
            let file_name = Path::new(file_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(file_path);
            for pattern in &self.patterns {
                let slot = &mut touched[pattern.category.index()];
                if !*slot
                    && (pattern.pattern.matches(file_path) || pattern.pattern.matches(file_name))
                {
                    *slot = true;
                }
            }
        }
        touched
    }

    /// Check if the config has any patterns.
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_patterns_include_cicd() {
        let config = SensitivePathConfig::with_defaults();
        assert!(config.matches(".github/workflows/ci.yml"));
        assert!(config.matches(".gitlab-ci.yml"));
        assert!(config.matches("Jenkinsfile"));
    }

    #[test]
    fn default_patterns_include_dependencies() {
        let config = SensitivePathConfig::with_defaults();
        assert!(config.matches("package.json"));
        assert!(config.matches("Cargo.toml"));
        assert!(config.matches("yarn.lock"));
    }

    #[test]
    fn default_patterns_include_credentials() {
        let config = SensitivePathConfig::with_defaults();
        assert!(config.matches("server.pem"));
        assert!(config.matches("private.key"));
        assert!(config.matches(".env"));
        assert!(config.matches(".env.production"));
    }

    #[test]
    fn default_patterns_include_build_scripts() {
        let config = SensitivePathConfig::with_defaults();
        assert!(config.matches("Makefile"));
        assert!(config.matches("Dockerfile"));
        assert!(config.matches("docker-compose.yml"));
    }

    #[test]
    fn non_sensitive_files_do_not_match() {
        let config = SensitivePathConfig::with_defaults();
        assert!(!config.matches("src/main.rs"));
        assert!(!config.matches("README.md"));
        assert!(!config.matches("test.js"));
    }

    #[test]
    fn find_matches_returns_all_matches() {
        let config = SensitivePathConfig::with_defaults();
        // Cargo.toml should match dependency pattern
        let matches = config.find_matches("Cargo.toml");
        assert!(!matches.is_empty());
        assert!(
            matches
                .iter()
                .any(|m| m.category == SensitiveCategory::Dependency)
        );
    }

    #[test]
    fn category_base_weights() {
        assert_eq!(SensitiveCategory::CiCd.base_weight(), 1.0);
        assert_eq!(SensitiveCategory::Credentials.base_weight(), 1.0);
        assert_eq!(SensitiveCategory::BuildScript.base_weight(), 1.0);
        assert_eq!(SensitiveCategory::Dependency.base_weight(), 0.5);
    }
}
