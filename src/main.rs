use clap::{Parser, Subcommand};
use std::time::{SystemTime, UNIX_EPOCH};

mod git_log;
mod baseline;
mod aliases;
mod allowlist;
mod progress;
mod report;
mod sensitive_paths;
mod signals;
mod snapshot;
mod scanner;

use aliases::AliasMap;
use allowlist::CIAllowlist;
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
    /// Lower bound for commit timestamps (git-rev-spec compatible).
    #[arg(long)]
    since: Option<String>,
    /// Upper bound for commit timestamps (git-rev-spec compatible).
    #[arg(long)]
    until: Option<String>,
    /// Number of top suspicious commits to return.
    #[arg(long, default_value_t = 200)]
    top: usize,
    /// Minimum score required to include a commit in the report.
    #[arg(long, default_value_t = 3.0)]
    threshold: f64,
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
    /// Disable progress bar output.
    #[arg(long)]
    no_progress: bool,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => run_scan(args),
    }
}

fn run_scan(args: ScanArgs) -> anyhow::Result<()> {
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
    let mut scanner = Scanner::new(aliases, ci_allowlist, args.first_commit_window, sensitive_paths);

    // Build baselines (first pass)
    let spinner = progress::create_spinner("Building baselines", args.no_progress);
    let scanned_commits = scanner.build_baselines(
        &args.repo,
        args.since.as_deref(),
        args.until.as_deref(),
        args.all_branches,
        spinner.as_ref(),
    )?;
    if let Some(pb) = spinner {
        pb.finish_and_clear();
    }

    // Scan for suspicious commits (second pass)
    let progress_bar = progress::create_progress_bar(scanned_commits, "Scanning commits", args.no_progress);
    let scan_result = scanner.scan_suspicious(
        &args.repo,
        args.since.as_deref(),
        args.until.as_deref(),
        args.all_branches,
        args.threshold,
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
        first_commit_window: args.first_commit_window,
        aliases: args.aliases.clone(),
        sensitive_paths: args.sensitive_paths.clone(),
        output: args.output.clone(),
        actor_top_commits: args.actor_top_commits,
        actor_ranking: args.actor_ranking.clone(),
        all_branches: args.all_branches,
    };

    let stats = ScanStats {
        scanned_commits,
        suspicious_count: scan_result.suspicious_count,
        actor_count,
        suspicious_actor_count,
    };

    let report = Report {
        schema_version: "mvp-003".to_string(),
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
