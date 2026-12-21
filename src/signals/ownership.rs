//! File ownership anomaly detection for unfamiliar directory access.

use std::collections::HashSet;

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{extract_directory, CommitContext, SignalDetector, SignalKind};

pub const OWNERSHIP_DIR_DEPTH: usize = 2;
pub const UNFAMILIAR_THRESHOLD: f64 = 0.5;
/// Commits the actor must have made before this one for the signal to fire.
pub const MIN_COMMITS_FOR_OWNERSHIP: u64 = 5;

/// Detects commits where a contributor modifies files in directories
/// they had never touched before that commit.
///
/// The baseline is built from the whole history, including the commit being
/// scored, so "has this actor touched the directory" is always yes. What the
/// baseline records instead is the actor's earliest commit in each directory:
/// a directory is unfamiliar only when the scored commit is that commit.
pub struct FileOwnershipAnomalyDetector;

/// True when `sha` is the actor's first commit in `dir`.
fn is_first_touch(baseline: &ActorBaseline, dir: &str, sha: &str) -> bool {
    match baseline.dir_first_touch.get(dir) {
        Some(first_sha) => first_sha == sha,
        None => true,
    }
}

impl SignalDetector for FileOwnershipAnomalyDetector {
    fn name(&self) -> &'static str {
        "file_ownership_anomaly"
    }

    fn description(&self) -> &'static str {
        "Detect commits in unfamiliar directories for the actor"
    }

    fn kind(&self) -> SignalKind {
        SignalKind::Location
    }

    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        // Require history before this commit. `actor_commits_remaining` counts
        // this commit and every earlier one by the actor, so the number of
        // earlier commits is one less. Without this, every actor's first
        // commit would be 100% unfamiliar.
        if ctx.actor_commits_remaining <= MIN_COMMITS_FOR_OWNERSHIP {
            return vec![];
        }
        if ctx.commit.files.is_empty() {
            return vec![];
        }

        // Collect unfamiliar directories and count sensitive path touches
        let mut unfamiliar_dirs: HashSet<String> = HashSet::new();
        let mut unfamiliar_file_count = 0u64;
        let mut unfamiliar_sensitive_count = 0u64;

        for file in &ctx.commit.files {
            let dir = extract_directory(&file.path, OWNERSHIP_DIR_DEPTH);
            if dir.is_empty() {
                // Root-level files are not tracked for ownership
                continue;
            }
            if is_first_touch(baseline, &dir, &ctx.commit.sha) {
                unfamiliar_dirs.insert(dir);
                unfamiliar_file_count += 1;
                if ctx.sensitive_paths.matches(&file.path) {
                    unfamiliar_sensitive_count += 1;
                }
            }
        }

        let total_files = ctx.commit.files.len() as f64;
        let unfamiliar_ratio = unfamiliar_file_count as f64 / total_files;

        if unfamiliar_ratio <= UNFAMILIAR_THRESHOLD {
            return vec![];
        }

        // Calculate weight with bonuses
        let mut weight = 1.0;

        // Sensitive path bonus
        if unfamiliar_sensitive_count > 0 {
            weight += 0.5;
        }

        // High unfamiliar bonus (>80%)
        if unfamiliar_ratio > 0.8 {
            weight += 0.5;
        }

        let mut dirs_list: Vec<_> = unfamiliar_dirs.into_iter().collect();
        dirs_list.sort();
        dirs_list.truncate(5);

        vec![Signal {
            signal_type: "file_ownership_anomaly".to_string(),
            value: format!(
                "unfamiliar_ratio={:.2} dirs=[{}] sensitive={}",
                unfamiliar_ratio,
                dirs_list.join(", "),
                unfamiliar_sensitive_count
            ),
            weight,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_helpers::{
        make_baseline_with_directories, make_commit_with_paths, TestFixture,
    };

    #[test]
    fn file_ownership_anomaly_detects_unfamiliar_dirs() {
        // Actor has touched src/utils, now touches src/auth (unfamiliar)
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs", "src/auth/logout.rs"], 14);
        let fixture = TestFixture::new();
        let ctx = fixture.context_with_window(&commit, 3, 10);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "file_ownership_anomaly");
        assert!(signal.value.contains("unfamiliar_ratio=1.00"));
        assert!(signal.value.contains("src/auth"));
    }

    #[test]
    fn file_ownership_anomaly_no_signal_when_familiar() {
        // Actor has touched src/auth before
        let baseline = make_baseline_with_directories(10, 14, &["src/auth"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs", "src/auth/logout.rs"], 14);
        let fixture = TestFixture::new();
        let ctx = fixture.context_with_window(&commit, 3, 10);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn file_ownership_anomaly_respects_threshold() {
        // 1 familiar, 1 unfamiliar = 50% unfamiliar, which is <= threshold (no signal)
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/utils/helper.rs", "src/auth/login.rs"], 14);
        let fixture = TestFixture::new();
        let ctx = fixture.context_with_window(&commit, 3, 10);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(
            signals.is_empty(),
            "50% unfamiliar should not trigger (threshold is >50%)"
        );
    }

    #[test]
    fn file_ownership_anomaly_triggers_above_threshold() {
        // 1 familiar, 2 unfamiliar = 66.7% unfamiliar (above threshold)
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(
            &[
                "src/utils/helper.rs",
                "src/auth/login.rs",
                "src/auth/logout.rs",
            ],
            14,
        );
        let fixture = TestFixture::new();
        let ctx = fixture.context_with_window(&commit, 3, 10);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("unfamiliar_ratio=0.67"));
    }

    #[test]
    fn file_ownership_anomaly_fires_only_on_first_touch() {
        // The baseline records the actor's earliest commit in src/auth.
        let commit = make_commit_with_paths(&["src/auth/login.rs"], 14);
        let fixture = TestFixture::new();
        let ctx = fixture.context_with_window(&commit, 3, 10);
        let detector = FileOwnershipAnomalyDetector;

        // This commit is that earliest commit: src/auth was new to the actor.
        let mut first = make_baseline_with_directories(10, 14, &["src/utils"]);
        first
            .dir_first_touch
            .insert("src/auth".to_string(), commit.sha.clone());
        assert_eq!(detector.detect(&ctx, &first).len(), 1);

        // An earlier commit already touched src/auth: familiar.
        let mut later = make_baseline_with_directories(10, 14, &["src/utils"]);
        later
            .dir_first_touch
            .insert("src/auth".to_string(), "an-earlier-sha".to_string());
        assert!(detector.detect(&ctx, &later).is_empty());
    }

    #[test]
    fn file_ownership_anomaly_sensitive_path_bonus() {
        // Unfamiliar sensitive paths get +0.5 bonus
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&[".github/workflows/ci.yml"], 14);
        let fixture = TestFixture::with_sensitive_defaults();
        let ctx = fixture.context_with_window(&commit, 3, 10);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        // Base 1.0 + sensitive 0.5 + high ratio 0.5 = 2.0
        assert!((signals[0].weight - 2.0).abs() < 0.01);
    }

    #[test]
    fn file_ownership_anomaly_requires_prior_history() {
        // The requirement is on commits before this one, not the actor's
        // final total: a prolific actor's early commits must not fire.
        let baseline = make_baseline_with_directories(200, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs"], 14);
        let fixture = TestFixture::new();
        let detector = FileOwnershipAnomalyDetector;

        // 5th commit by the actor: only 4 earlier commits.
        let early = fixture.context_with_window(&commit, 3, 5);
        assert!(
            detector.detect(&early, &baseline).is_empty(),
            "fewer than 5 earlier commits should not trigger"
        );

        // 6th commit: 5 earlier commits.
        let established = fixture.context_with_window(&commit, 3, 6);
        assert_eq!(detector.detect(&established, &baseline).len(), 1);
    }

    #[test]
    fn file_ownership_anomaly_ignores_root_level_files() {
        // Root-level files should not count toward unfamiliar ratio
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["README.md", "Cargo.toml"], 14);
        let fixture = TestFixture::new();
        let ctx = fixture.context_with_window(&commit, 3, 10);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(
            signals.is_empty(),
            "Root-level files should not trigger ownership signal"
        );
    }

    #[test]
    fn file_ownership_anomaly_high_ratio_bonus() {
        // >80% unfamiliar gets +0.5 bonus
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        // 5 unfamiliar files = 100% unfamiliar
        let commit = make_commit_with_paths(
            &[
                "src/auth/a.rs",
                "src/auth/b.rs",
                "src/auth/c.rs",
                "src/auth/d.rs",
                "src/auth/e.rs",
            ],
            14,
        );
        let fixture = TestFixture::new();
        let ctx = fixture.context_with_window(&commit, 3, 10);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        // Base 1.0 + high ratio 0.5 = 1.5
        assert!((signals[0].weight - 1.5).abs() < 0.01);
    }
}
