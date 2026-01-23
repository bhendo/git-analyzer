use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::borrow::Cow;
use std::io::BufReader;
use std::time::{SystemTime, UNIX_EPOCH};

mod git_log;
mod baseline;
mod aliases;

use git_log::{GitCommit, GitLogStream, spawn_git_log};
use baseline::{BaselineStats, parse_hour};
use aliases::AliasMap;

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
    let output_path = args.output.clone();
    let aliases = AliasMap::from_path(args.aliases.as_deref())?;
    let scan = ScanConfig {
        since,
        until,
        top: args.top,
        threshold: args.threshold,
        aliases: args.aliases.clone(),
        output: output_path.clone(),
    };
    let mut stats = ScanStats {
        scanned_commits: 0,
        suspicious_count: 0,
    };
    let mut baselines = BaselineStats::default();

    scan_git_log(&args, |commit| {
        stats.scanned_commits += 1;
        let actor_key = actor_key(commit, &aliases);
        baselines.update(
            actor_key.as_ref(),
            commit.additions,
            commit.deletions,
            commit.files.len() as u64,
            &commit.author_time,
        );
        Ok(())
    })?;

    let mut suspicious = Vec::new();
    let mut suspicious_total = 0u64;
    scan_git_log(&args, |commit| {
        let (score, signals) = score_commit(&baselines, &aliases, commit);
        if score >= scan.threshold {
            suspicious_total += 1;
            let summary = CommitSummary {
                additions: commit.additions,
                deletions: commit.deletions,
                files_changed: commit.files.len() as u64,
                parents: commit.parents.clone(),
                message: commit.message.clone(),
            };
            let author_email = aliases.canonical_email(&commit.author.email);
            let committer_email = aliases.canonical_email(&commit.committer.email);
            let entry = SuspiciousCommit {
                sha: commit.sha.clone(),
                author: Identity {
                    name: commit.author.name.clone(),
                    email: author_email.to_string(),
                },
                committer: Identity {
                    name: commit.committer.name.clone(),
                    email: committer_email.to_string(),
                },
                ts: commit.author_time.clone(),
                score,
                signals,
                summary,
            };
            insert_top_suspicious(&mut suspicious, entry, scan.top);
        }
        Ok(())
    })?;
    suspicious.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    stats.suspicious_count = suspicious_total;

    let report = Report {
        schema_version: "mvp-001".to_string(),
        version: "0.1.0".to_string(),
        generated_at_unix,
        repo: args.repo,
        scan,
        stats,
        suspicious,
    };
    let output = serde_json::to_string_pretty(&report)?;
    if let Some(path) = output_path {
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

const MIN_SIZE_ZSCORE: f64 = 2.0;
const OFF_HOURS_RATIO: f64 = 0.05;
const MIN_COMMITS_FOR_HOUR_SIGNAL: u64 = 20;

fn actor_key<'a>(commit: &'a GitCommit, aliases: &'a AliasMap) -> Cow<'a, str> {
    if commit.author.email.is_empty() {
        Cow::Borrowed(commit.author.name.as_str())
    } else {
        Cow::Borrowed(aliases.canonical_email(&commit.author.email))
    }
}

fn scan_git_log<F>(args: &ScanArgs, mut handle: F) -> anyhow::Result<()>
where
    F: FnMut(&GitCommit) -> anyhow::Result<()>,
{
    let mut child = spawn_git_log(
        &args.repo,
        args.since.as_deref(),
        args.until.as_deref(),
    )?;
    let stdout = child.stdout.take().context("git log missing stdout")?;
    let mut stream = GitLogStream::new(BufReader::new(stdout));
    while let Some(commit) = stream.next() {
        let commit = commit?;
        handle(&commit)?;
    }

    let status = child.wait().context("failed to wait on git log")?;
    if !status.success() {
        bail!("git log exited with status: {status}");
    }

    Ok(())
}

fn score_commit(
    baselines: &BaselineStats,
    aliases: &AliasMap,
    commit: &GitCommit,
) -> (f64, Vec<Signal>) {
    let mut signals = Vec::new();
    let actor = actor_key(commit, aliases);
    let baseline = match baselines.actor(actor.as_ref()) {
        Some(value) => value,
        None => return (0.0, signals),
    };

    add_size_signal(
        &baseline.size.additions,
        commit.additions as f64,
        "additions",
        &mut signals,
    );
    add_size_signal(
        &baseline.size.deletions,
        commit.deletions as f64,
        "deletions",
        &mut signals,
    );
    add_size_signal(
        &baseline.size.files_changed,
        commit.files.len() as f64,
        "files_changed",
        &mut signals,
    );

    if let Some(hour) = parse_hour(&commit.author_time) {
        let total = baseline.total_commits();
        if total >= MIN_COMMITS_FOR_HOUR_SIGNAL {
            let count = baseline.hourly_histogram[hour];
            let ratio = count as f64 / total as f64;
            if ratio <= OFF_HOURS_RATIO {
                let weight = if ratio <= 0.02 { 1.5 } else { 1.0 };
                signals.push(Signal {
                    signal_type: "off_hours".to_string(),
                    value: format!("utc_hour={hour} ratio={ratio:.3}"),
                    weight,
                });
            }
        }
    }

    let score = signals.iter().map(|signal| signal.weight).sum();
    (score, signals)
}

fn add_size_signal(stats: &baseline::Welford, value: f64, label: &str, signals: &mut Vec<Signal>) {
    let stddev = stats.stddev().unwrap_or(0.0);
    if stddev <= 0.0 {
        return;
    }
    let mean = stats.mean();
    if value <= mean {
        return;
    }
    let zscore = (value - mean) / stddev;
    if zscore < MIN_SIZE_ZSCORE {
        return;
    }
    signals.push(Signal {
        signal_type: "size_outlier".to_string(),
        value: format!("{label}={value:.0} z={zscore:.2}"),
        weight: zscore,
    });
}

fn insert_top_suspicious(
    suspicious: &mut Vec<SuspiciousCommit>,
    entry: SuspiciousCommit,
    top: usize,
) {
    if top == 0 {
        return;
    }
    suspicious.push(entry);
    if suspicious.len() > top {
        suspicious.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
        suspicious.truncate(top);
    }
}
