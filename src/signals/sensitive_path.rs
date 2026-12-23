//! Sensitive path detection for security-critical file modifications.

use crate::baseline::{ActorBaseline, parse_timestamp};
use crate::report::Signal;
use crate::sensitive_paths::SensitiveCategory;

use super::new_author::NEW_AUTHOR_DAYS;
use super::{CommitContext, SignalDetector, SignalKind};

/// Share of the repository's earlier edits in a category below which the
/// actor is an outsider to it, and the most such edits an outsider can have.
pub const OUTSIDER_SHARE: f64 = 0.05;
pub const OUTSIDER_MAX_EDITS: u64 = 10;
/// The same pair for an occasional editor, who gets half the bonus.
pub const OCCASIONAL_SHARE: f64 = 0.10;
pub const OCCASIONAL_MAX_EDITS: u64 = 20;
/// A project is being set up for this long after its history begins. It is
/// the same month in which `new_author` treats every author as a founder.
pub const SETUP_DAYS: f64 = NEW_AUTHOR_DAYS;

/// Detects commits that modify security-sensitive files.
///
/// Weight is the category's base weight plus a rarity bonus. The bonus asks
/// whether this actor is one of the people who normally edit that category of
/// file in this repository, counting only commits made before this one.
///
/// The actor's own rate is deliberately not used. A new identity whose few
/// commits all touch sensitive files has a high rate, which made the commits
/// most worth a look the ones that got no bonus.
pub struct SensitivePathDetector;

/// How unusual it is for this actor to edit a category, given how many of
/// the repository's earlier edits to it were theirs. `during_setup` says
/// whether the project was still being set up when the commit was made.
pub fn rarity_bonus(actor_prior: u64, repo_prior: u64, during_setup: bool) -> f64 {
    // Nobody edited this category before, so there are no usual editors to
    // compare with. Whoever sets a project up is in this position, and gets
    // no bonus. After that, the first workflow in a project that has run
    // without one is an outsider's edit, whoever makes it.
    if repo_prior == 0 {
        return if during_setup { 0.0 } else { 1.0 };
    }
    let share = actor_prior as f64 / repo_prior as f64;
    if share < OUTSIDER_SHARE && actor_prior < OUTSIDER_MAX_EDITS {
        1.0
    } else if share < OCCASIONAL_SHARE && actor_prior < OCCASIONAL_MAX_EDITS {
        0.5
    } else {
        0.0
    }
}

/// Whether the commit was made while the project was being set up. Also true
/// when the scan cannot tell when the history began, so that not knowing
/// adds no weight.
fn during_setup(ctx: &CommitContext) -> bool {
    let (Some(start), Some(now)) = (
        ctx.history_start_ts,
        parse_timestamp(&ctx.commit.author_time),
    ) else {
        return true;
    };
    now - start <= (SETUP_DAYS * 86_400.0) as i64
}

impl SignalDetector for SensitivePathDetector {
    fn name(&self) -> &'static str {
        "sensitive_path"
    }

    fn description(&self) -> &'static str {
        "Detect commits that modify security-sensitive files"
    }

    fn kind(&self) -> SignalKind {
        SignalKind::Target
    }

    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        if ctx.sensitive_paths.is_empty() {
            return vec![];
        }

        // Collect all matches from files in this commit
        let mut all_matches = Vec::new();
        for file in &ctx.commit.files {
            let matches = ctx.sensitive_paths.find_matches(&file.path);
            all_matches.extend(matches);
        }

        if all_matches.is_empty() {
            return vec![];
        }

        // Score each category the commit touches and keep the highest.
        let during_setup = during_setup(ctx);
        let mut best: Option<(SensitiveCategory, f64)> = None;
        for category in SensitiveCategory::ALL {
            if !all_matches.iter().any(|m| m.category == category) {
                continue;
            }
            let index = category.index();
            let weight = category.base_weight()
                + rarity_bonus(
                    ctx.sensitive_history.actor[index],
                    ctx.sensitive_history.repo[index],
                    during_setup,
                );
            if best.is_none_or(|(_, current)| weight > current) {
                best = Some((category, weight));
            }
        }
        let Some((category, weight)) = best else {
            return vec![];
        };
        let index = category.index();

        // Format paths for output: path(pattern)
        let paths_str: Vec<String> = all_matches
            .iter()
            .map(|m| format!("{}({})", m.path, m.pattern))
            .collect();

        vec![Signal {
            signal_type: "sensitive_path".to_string(),
            value: format!(
                "paths=[{}] category={} prior_edits={} repo_prior_edits={} files={}",
                paths_str.join(", "),
                category.name(),
                ctx.sensitive_history.actor[index],
                ctx.sensitive_history.repo[index],
                all_matches.len()
            ),
            weight,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_log::{GitCommit, GitFileStat};
    use crate::signals::SensitiveHistory;
    use crate::signals::test_helpers::{TestFixture, make_baseline_with_commits, make_commit};

    fn commit_touching(paths: &[&str]) -> GitCommit {
        let mut commit = make_commit(100, 50, 1, 14);
        commit.files = paths
            .iter()
            .map(|path| GitFileStat {
                additions: Some(10),
                deletions: Some(5),
                path: path.to_string(),
            })
            .collect();
        commit
    }

    /// Earlier edits in one category: (by the actor, by anyone).
    fn history(category: SensitiveCategory, actor: u64, repo: u64) -> SensitiveHistory {
        let mut history = SensitiveHistory::default();
        history.actor[category.index()] = actor;
        history.repo[category.index()] = repo;
        history
    }

    const DAY: i64 = 86_400;
    /// 2024-01-01T14:00:00Z, the author time `make_commit(.., 14)` uses.
    const COMMIT_TS: i64 = 1_704_117_600;

    /// The weight when the scan does not know when the history began.
    fn weight_of(commit: &GitCommit, history: SensitiveHistory) -> Option<f64> {
        weight_in_history(commit, history, None)
    }

    fn weight_in_history(
        commit: &GitCommit,
        history: SensitiveHistory,
        history_start: Option<i64>,
    ) -> Option<f64> {
        let fixture = TestFixture::with_sensitive_defaults();
        let mut ctx = fixture.context_with_sensitive_history(commit, history);
        ctx.history_start_ts = history_start;
        let baseline = make_baseline_with_commits(30, 14);
        let signals = SensitivePathDetector.detect(&ctx, &baseline);
        assert!(signals.len() <= 1);
        signals.first().map(|signal| {
            assert_eq!(signal.signal_type, "sensitive_path");
            signal.weight
        })
    }

    #[test]
    fn an_outsider_to_the_ci_files_gets_the_full_bonus() {
        let commit = commit_touching(&[".github/workflows/ci.yml"]);
        // Others made all 40 earlier CI edits.
        let weight = weight_of(&commit, history(SensitiveCategory::CiCd, 0, 40)).unwrap();
        assert!(
            (weight - 2.0).abs() < 0.01,
            "base 1.0 + bonus 1.0, got {weight}"
        );
    }

    #[test]
    fn an_occasional_editor_gets_half_the_bonus() {
        let commit = commit_touching(&["Cargo.toml"]);
        // 3 of 40 earlier dependency edits: 7.5% of them.
        let weight = weight_of(&commit, history(SensitiveCategory::Dependency, 3, 40)).unwrap();
        assert!(
            (weight - 1.0).abs() < 0.01,
            "base 0.5 + bonus 0.5, got {weight}"
        );
    }

    #[test]
    fn a_usual_editor_gets_no_bonus() {
        let commit = commit_touching(&[".gitlab-ci.yml"]);
        let weight = weight_of(&commit, history(SensitiveCategory::CiCd, 20, 40)).unwrap();
        assert!((weight - 1.0).abs() < 0.01, "base 1.0 only, got {weight}");
    }

    #[test]
    fn a_new_identity_whose_commits_all_touch_sensitive_files_is_an_outsider() {
        // The event-stream case: 2 of the repository's 129 earlier edits to
        // package.json, by someone with a handful of commits. The actor's own
        // rate is high, which used to cancel the bonus.
        let commit = commit_touching(&["package.json"]);
        let weight = weight_of(&commit, history(SensitiveCategory::Dependency, 2, 129)).unwrap();
        assert!(
            (weight - 1.5).abs() < 0.01,
            "base 0.5 + bonus 1.0, got {weight}"
        );
    }

    #[test]
    fn the_first_edit_in_a_category_gets_no_bonus_while_the_project_is_set_up() {
        // The history began ten days before this commit.
        let commit = commit_touching(&[".github/workflows/ci.yml"]);
        let start = Some(COMMIT_TS - 10 * DAY);
        let weight = weight_in_history(&commit, SensitiveHistory::default(), start).unwrap();
        assert!((weight - 1.0).abs() < 0.01, "base 1.0 only, got {weight}");

        // The last day of setup is the thirtieth, as it is for `new_author`.
        let start = Some(COMMIT_TS - 30 * DAY);
        let weight = weight_in_history(&commit, SensitiveHistory::default(), start).unwrap();
        assert!((weight - 1.0).abs() < 0.01, "base 1.0 only, got {weight}");
    }

    #[test]
    fn the_first_edit_in_a_category_of_an_old_project_is_an_outsiders() {
        // The first workflow of a project that ran without one for years.
        let commit = commit_touching(&[".github/workflows/ci.yml"]);
        let start = Some(COMMIT_TS - 900 * DAY);
        let weight = weight_in_history(&commit, SensitiveHistory::default(), start).unwrap();
        assert!(
            (weight - 2.0).abs() < 0.01,
            "base 1.0 + bonus 1.0, got {weight}"
        );

        let start = Some(COMMIT_TS - 31 * DAY);
        let weight = weight_in_history(&commit, SensitiveHistory::default(), start).unwrap();
        assert!(
            (weight - 2.0).abs() < 0.01,
            "base 1.0 + bonus 1.0, got {weight}"
        );
    }

    #[test]
    fn the_first_edit_in_a_category_gets_no_bonus_when_the_history_start_is_unknown() {
        let commit = commit_touching(&[".github/workflows/ci.yml"]);
        let weight = weight_in_history(&commit, SensitiveHistory::default(), None).unwrap();
        assert!((weight - 1.0).abs() < 0.01, "base 1.0 only, got {weight}");
    }

    #[test]
    fn the_age_of_the_project_matters_only_for_a_categorys_first_edit() {
        // Once a category has usual editors, they are what the actor is
        // compared with, however old the project is.
        let commit = commit_touching(&[".gitlab-ci.yml"]);
        let usual_editor = history(SensitiveCategory::CiCd, 20, 40);
        for start in [Some(COMMIT_TS - 10 * DAY), Some(COMMIT_TS - 900 * DAY)] {
            let weight = weight_in_history(&commit, usual_editor, start).unwrap();
            assert!((weight - 1.0).abs() < 0.01, "base 1.0 only, got {weight}");
        }
        assert_eq!(rarity_bonus(0, 0, true), 0.0);
        assert_eq!(rarity_bonus(0, 0, false), 1.0);
        assert_eq!(rarity_bonus(0, 40, true), rarity_bonus(0, 40, false));
    }

    #[test]
    fn a_small_share_of_a_large_history_is_not_rare_once_the_count_is_high() {
        // 30 of 20,000 is 0.15%, but someone with 30 such edits knows the files.
        assert_eq!(rarity_bonus(30, 20_000, false), 0.0);
        assert_eq!(rarity_bonus(12, 20_000, false), 0.5);
        assert_eq!(rarity_bonus(9, 20_000, false), 1.0);
    }

    #[test]
    fn categories_are_judged_separately_and_the_highest_wins() {
        // A regular editor of the dependency file who has never touched CI.
        let commit = commit_touching(&["package.json", ".github/workflows/release.yml"]);
        let mut history = history(SensitiveCategory::Dependency, 60, 100);
        history.repo[SensitiveCategory::CiCd.index()] = 25;
        let fixture = TestFixture::with_sensitive_defaults();
        let ctx = fixture.context_with_sensitive_history(&commit, history);
        let baseline = make_baseline_with_commits(30, 14);
        let signals = SensitivePathDetector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 2.0).abs() < 0.01);
        assert!(
            signals[0].value.contains("category=ci_cd"),
            "{}",
            signals[0].value
        );
        assert!(
            signals[0]
                .value
                .contains("prior_edits=0 repo_prior_edits=25")
        );
        assert!(signals[0].value.contains("package.json(package.json)"));
    }

    #[test]
    fn sensitive_path_no_signal_for_regular_files() {
        let commit = make_commit(100, 50, 5, 14); // Regular files (file0.rs, etc.)
        assert!(weight_of(&commit, SensitiveHistory::default()).is_none());
    }

    #[test]
    fn build_files_action_definitions_and_editor_tasks_are_sensitive() {
        for path in [
            "m4/build-to-host.m4",
            "configure.ac",
            "CMakeLists.txt",
            "cmake/tuklib_common.cmake",
            "pom.xml",
            "app/build.gradle.kts",
            "setup.py",
            "build.rs",
            "vite.config.js",
            "postcss.config.mjs",
            "action.yml",
            ".github/actions/setup/run.sh",
            ".vscode/tasks.json",
            "packages/app/.vscode/tasks.json",
        ] {
            let commit = commit_touching(&[path]);
            assert!(
                weight_of(&commit, SensitiveHistory::default()).is_some(),
                "{path} should match a default sensitive pattern"
            );
        }
        for path in [
            "src/config.js",
            "docs/building.md",
            ".vscode/settings.json",
            "packages/app/.vscode/settings.json",
            "docs/tasks.json",
        ] {
            let commit = commit_touching(&[path]);
            assert!(
                weight_of(&commit, SensitiveHistory::default()).is_none(),
                "{path} should not match"
            );
        }
    }
}
