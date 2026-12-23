use clap::{Parser, Subcommand};
use std::time::{SystemTime, UNIX_EPOCH};

mod aliases;
mod allowlist;
mod baseline;
mod copies;
mod git_log;
mod progress;
mod refs;
mod report;
mod scanner;
mod sensitive_paths;
mod signals;
mod signature;
mod snapshot;

use aliases::AliasMap;
use allowlist::CIAllowlist;
use git_log::LogOptions;
use report::{Report, ScanConfig, ScanStats};
use scanner::Scanner;
use sensitive_paths::SensitivePathConfig;

#[derive(Parser)]
#[command(name = "git-analyzer")]
#[command(about = "Analyze git history for anomalous commits", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Scan(ScanArgs),
}

#[derive(Parser)]
struct ScanArgs {
    /// Path to the git repository to scan.
    #[arg(long, default_value = ".")]
    repo: String,
    /// Only commits after this date, as `git log --since` reads it. Shrinks
    /// the baselines too, and switches off the new_author signal.
    #[arg(long)]
    since: Option<String>,
    /// Only commits before this date, as `git log --until` reads it. Shrinks the baselines too.
    #[arg(long)]
    until: Option<String>,
    /// Number of top suspicious commits to return.
    #[arg(long, default_value_t = 200)]
    top: usize,
    /// Minimum score required to include a commit in the report.
    /// A threshold of 0 lists every commit.
    #[arg(long, default_value_t = 3.0)]
    threshold: f64,
    /// Different kinds of evidence a commit needs before it is reported, on
    /// top of the threshold. Each signal belongs to one kind (see
    /// --list-signals); signals of the same kind count once. Use 1 to report
    /// on the score alone. Lowered, with a warning, when the active signals
    /// cover fewer kinds than this.
    #[arg(long, default_value_t = 2)]
    min_signal_kinds: usize,
    /// Number of earliest commits per actor to treat as "first-time" activity.
    #[arg(long, default_value_t = 3)]
    first_commit_window: usize,
    /// Path to a newline-delimited alias file mapping identities.
    #[arg(long)]
    aliases: Option<String>,
    /// Path to a newline-delimited file of CI/bot emails to allowlist.
    #[arg(long)]
    ci_allowlist: Option<String>,
    /// Path to a file defining additional sensitive path patterns.
    #[arg(long)]
    sensitive_paths: Option<String>,
    /// Optional output path for the JSON report (stdout if omitted).
    #[arg(long)]
    output: Option<String>,
    /// Number of top suspicious commits per actor in profile.
    #[arg(long, default_value_t = 5)]
    actor_top_commits: usize,
    /// Ranking metric for actors: "total_score" or "max_commit_score".
    #[arg(long, default_value = "total_score")]
    actor_ranking: String,
    /// Scan all branches and refs instead of just HEAD.
    #[arg(long)]
    all_branches: bool,
    /// With --all-branches, score every cherry-picked copy of a change as a
    /// separate commit. By default a change that appears on several branches
    /// is scored once, where it is oldest.
    #[arg(long)]
    keep_copies: bool,
    /// Do not compute what each merge commit itself introduced.
    /// Merge commits then show no file changes, as git reports by default.
    /// Use this with git older than 2.36, a read-only repository, or when
    /// re-merging is too slow.
    #[arg(long)]
    no_merge_diff: bool,
    /// Disable progress bar output.
    #[arg(long)]
    no_progress: bool,
    /// Disable specific signal detectors (can be repeated).
    #[arg(long = "disable-signal", value_name = "NAME")]
    disable_signals: Vec<String>,
    /// Enable only specific signal detectors (can be repeated).
    /// When used, only the specified signals run (all others disabled).
    #[arg(long = "enable-signal", value_name = "NAME")]
    enable_signals: Vec<String>,
    /// List available signal detectors and exit.
    #[arg(long)]
    list_signals: bool,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => run_scan(args),
    }
}

fn run_scan(args: ScanArgs) -> anyhow::Result<()> {
    use anyhow::bail;

    // Handle --list-signals: print available signals and exit
    if args.list_signals {
        let registry = signals::DetectorRegistry::new();
        println!("Available signal detectors:\n");
        let kinds = registry.kinds();
        for ((name, desc), (_, kind)) in registry.list().into_iter().zip(kinds) {
            println!("  {:<28} {:<11} {}", name, kind.name(), desc);
        }
        println!("\nThe middle column is the kind of evidence, counted by --min-signal-kinds.");
        println!("\nUsage:");
        println!("  --enable-signal <name>   Run only specified signals (can repeat)");
        println!("  --disable-signal <name>  Disable specific signals (can repeat)");
        return Ok(());
    }

    let generated_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let aliases = AliasMap::from_path(args.aliases.as_deref())?;
    let mut ci_allowlist = CIAllowlist::with_defaults();
    if let Some(path) = args.ci_allowlist.as_deref() {
        ci_allowlist.extend_from_path(path)?;
    }
    let mut sensitive_paths = SensitivePathConfig::with_defaults();
    if let Some(path) = args.sensitive_paths.as_deref() {
        sensitive_paths.extend_from_path(path)?;
    }

    // Validate signal names and check for conflicts
    let registry = signals::DetectorRegistry::new();
    let all_names: Vec<String> = args
        .enable_signals
        .iter()
        .chain(args.disable_signals.iter())
        .cloned()
        .collect();
    if !all_names.is_empty() {
        if let Err(invalid) = registry.validate_names(&all_names) {
            bail!(
                "Unknown signal names: {}. Use --list-signals to see available.",
                invalid.join(", ")
            );
        }
    }

    // Check for conflicts (same signal in both enable and disable)
    let conflicts: Vec<&String> = args
        .enable_signals
        .iter()
        .filter(|s| args.disable_signals.contains(s))
        .collect();
    if !conflicts.is_empty() {
        bail!(
            "Signal(s) cannot be both enabled and disabled: {}",
            conflicts
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    let mut detectors = registry.filtered(&args.enable_signals, &args.disable_signals);
    // How long an author has been around is a fact about the whole history.
    // A scan that starts at --since sees every author's first commit inside
    // the window, so anyone who was quiet until then would look new.
    if args.since.is_some() && detectors.iter().any(|d| d.name() == "new_author") {
        detectors.retain(|d| d.name() != "new_author");
        eprintln!(
            "warning: new_author does not run with --since, because an author's \
             first commit can be older than the scanned window"
        );
    }
    let mut scanner = Scanner::new(
        aliases,
        ci_allowlist,
        args.first_commit_window,
        sensitive_paths,
        detectors,
    );

    let collapse_copies = args.all_branches && !args.keep_copies;
    if collapse_copies {
        scanner.collapse_copies();
    }
    if scanner.has_detector("tag_only_commit") {
        match refs::off_branch_tags(&args.repo) {
            Ok(tags) => scanner.set_off_branch_tags(tags),
            Err(error) => eprintln!(
                "warning: could not list tags, so tag_only_commit will not fire: {error:#}"
            ),
        }
    }

    // The kinds rule cannot ask for more kinds than the active signals have.
    // Without this, a scan limited to one signal would report nothing.
    let reachable_kinds = scanner.reachable_kinds();
    let min_signal_kinds = args.min_signal_kinds.min(reachable_kinds.max(1));
    if min_signal_kinds < args.min_signal_kinds && args.threshold > 0.0 {
        eprintln!(
            "warning: the active signals cover {} kind(s) of evidence, so commits are \
             reported on {} kind(s) and not the {} asked for by --min-signal-kinds",
            reachable_kinds, min_signal_kinds, args.min_signal_kinds
        );
    }

    // Build baselines (first pass)
    let spinner = progress::create_spinner("Building baselines", args.no_progress);
    let log_options = LogOptions {
        repo: &args.repo,
        since: args.since.as_deref(),
        until: args.until.as_deref(),
        all_branches: args.all_branches,
        merge_diff: !args.no_merge_diff,
    };
    let scanned_commits = scanner.build_baselines(&log_options, spinner.as_ref())?;
    if let Some(pb) = spinner {
        pb.finish_and_clear();
    }

    // Scan for suspicious commits (second pass)
    let progress_bar =
        progress::create_progress_bar(scanned_commits, "Scanning commits", args.no_progress);
    let scan_result = scanner.scan_suspicious(
        &log_options,
        args.threshold,
        min_signal_kinds,
        args.top,
        args.actor_top_commits,
        progress_bar.as_ref(),
    )?;
    if let Some(pb) = progress_bar {
        pb.finish_and_clear();
    }

    // Build actor profiles from aggregations
    let suspicious_actor_count = scan_result.actor_aggregations.len() as u64;
    let actors = scanner.build_actor_profiles(scan_result.actor_aggregations, &args.actor_ranking);

    // Count total actors from baselines
    let actor_count = scanner.baselines.actors_iter().count() as u64;

    let scan = ScanConfig {
        since: args.since.clone(),
        until: args.until.clone(),
        top: args.top,
        threshold: args.threshold,
        min_signal_kinds,
        first_commit_window: args.first_commit_window,
        aliases: args.aliases.clone(),
        sensitive_paths: args.sensitive_paths.clone(),
        output: args.output.clone(),
        actor_top_commits: args.actor_top_commits,
        actor_ranking: args.actor_ranking.clone(),
        all_branches: args.all_branches,
        collapse_copies,
        merge_diff: !args.no_merge_diff,
        enabled_signals: args.enable_signals.clone(),
        disabled_signals: args.disable_signals.clone(),
    };

    let stats = ScanStats {
        scanned_commits,
        suspicious_count: scan_result.suspicious_count,
        held_back_count: scan_result.held_back_count,
        copy_commits: scan_result.copy_commits,
        actor_count,
        suspicious_actor_count,
        signed_commits: scan_result.signed_commits,
        unparsed_numstat_lines: scan_result.unparsed_numstat_lines,
    };
    if stats.unparsed_numstat_lines > 0 {
        eprintln!(
            "warning: skipped {} diff-stat row(s) git printed that could not be parsed; \
             the file changes on those rows were not scored",
            stats.unparsed_numstat_lines
        );
    }

    let report = Report {
        schema_version: "mvp-006".to_string(),
        version: "0.1.0".to_string(),
        generated_at_unix,
        repo: args.repo,
        scan,
        stats,
        suspicious: scan_result.suspicious,
        actors,
    };

    let output = serde_json::to_string_pretty(&report)?;
    if let Some(path) = args.output {
        std::fs::write(path, output)?;
    } else {
        println!("{output}");
    }
    Ok(())
}
