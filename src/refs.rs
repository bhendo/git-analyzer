//! Tags that point at commits on no branch.

use std::collections::HashMap;
use std::process::Command;

use anyhow::{Context, Result, bail};

fn git(repo: &str, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .with_context(|| format!("failed to run git {}", args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Commits that a tag points at and that no branch contains, with the names
/// of those tags.
///
/// Local branches and remote-tracking branches both count as branches, so a
/// normal clone and a bare mirror give the same answer. A repository with no
/// branch at all, such as a CI checkout of a single tag, returns nothing:
/// there every tag would qualify and none would mean anything.
pub fn off_branch_tags(repo: &str) -> Result<HashMap<String, Vec<String>>> {
    let branches = git(
        repo,
        &[
            "for-each-ref",
            "--count=1",
            "--format=%(refname)",
            "refs/heads",
            "refs/remotes",
        ],
    )?;
    if branches.trim().is_empty() {
        return Ok(HashMap::new());
    }

    // "<object> <peeled object, for an annotated tag> <name>"
    let listing = git(
        repo,
        &[
            "for-each-ref",
            "--format=%(objectname) %(*objectname) %(refname:short)",
            "refs/tags",
        ],
    )?;
    let mut by_commit: HashMap<String, Vec<String>> = HashMap::new();
    for line in listing.lines() {
        let mut fields = line.splitn(3, ' ');
        let (Some(object), Some(peeled), Some(name)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let commit = if peeled.is_empty() { object } else { peeled };
        by_commit
            .entry(commit.to_string())
            .or_default()
            .push(name.to_string());
    }
    if by_commit.is_empty() {
        return Ok(by_commit);
    }

    // Everything tags reach that branches do not. Only tagged commits are kept.
    let off_branch = git(
        repo,
        &["rev-list", "--tags", "--not", "--branches", "--remotes"],
    )?;
    let mut result = HashMap::new();
    for sha in off_branch.lines() {
        if let Some(mut tags) = by_commit.remove(sha.trim()) {
            tags.sort();
            result.insert(sha.trim().to_string(), tags);
        }
    }
    Ok(result)
}
