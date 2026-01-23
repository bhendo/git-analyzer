use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::io::BufReader;
use std::time::{SystemTime, UNIX_EPOCH};

mod git_log;
mod baseline;

use git_log::{GitLogStream, spawn_git_log};
use baseline::BaselineStats;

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
    /// Path to a newline-delimited alias file mapping identities.
    #[arg(long)]
    aliases: Option<String>,
    /// Optional output path for the JSON report (stdout if omitted).
    #[arg(long)]
    output: Option<String>,
}

#[derive(Serialize)]
struct Report {
    schema_version: String,
    version: String,
    generated_at_unix: u64,
    repo: String,
    scan: ScanConfig,
    stats: ScanStats,
    suspicious: Vec<SuspiciousCommit>,
}

#[derive(Serialize)]
struct ScanConfig {
    since: Option<String>,
    until: Option<String>,
    top: usize,
    threshold: f64,
    aliases: Option<String>,
    output: Option<String>,
}

#[derive(Serialize)]
struct ScanStats {
    scanned_commits: u64,
    suspicious_count: u64,
}

#[derive(Serialize)]
struct SuspiciousCommit {
    sha: String,
    author: Identity,
    committer: Identity,
    ts: String,
    score: f64,
    signals: Vec<Signal>,
    summary: CommitSummary,
}

#[derive(Serialize)]
struct Identity {
    name: String,
    email: String,
}

#[derive(Serialize)]
struct Signal {
    signal_type: String,
    value: String,
    weight: f64,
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
    let since = args.since.clone();
    let until = args.until.clone();
    let scan = ScanConfig {
        since,
        until,
        top: args.top,
        threshold: args.threshold,
        aliases: args.aliases,
        output: args.output.clone(),
    };
    let mut stats = ScanStats {
        scanned_commits: 0,
        suspicious_count: 0,
    };
    let mut baselines = BaselineStats::default();

    let mut child = spawn_git_log(
        &args.repo,
        scan.since.as_deref(),
        scan.until.as_deref(),
    )?;
    let stdout = child.stdout.take().context("git log missing stdout")?;
    let mut stream = GitLogStream::new(BufReader::new(stdout));
    while let Some(commit) = stream.next() {
        let commit = commit?;
        stats.scanned_commits += 1;
        let actor_key = if commit.author.email.is_empty() {
            commit.author.name.as_str()
        } else {
            commit.author.email.as_str()
        };
        baselines.update(
            actor_key,
            commit.additions,
            commit.deletions,
            commit.files.len() as u64,
            &commit.author_time,
        );
    }

    let status = child.wait().context("failed to wait on git log")?;
    if !status.success() {
        bail!("git log exited with status: {status}");
    }
    let report = Report {
        schema_version: "mvp-001".to_string(),
        version: "0.1.0".to_string(),
        generated_at_unix,
        repo: args.repo,
        scan,
        stats,
        suspicious: Vec::new(),
    };
    let output = serde_json::to_string_pretty(&report)?;
    if let Some(path) = args.output {
        std::fs::write(path, output)?;
    } else {
        println!("{output}");
    }
    Ok(())
}

#[derive(Serialize)]
struct CommitSummary {
    additions: u64,
    deletions: u64,
    files_changed: u64,
    parents: Vec<String>,
    message: String,
}
