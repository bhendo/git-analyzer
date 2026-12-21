use anyhow::{Context, Result};
use std::io::BufRead;
use std::process::{Child, Command, Stdio};

use crate::signature::SignatureInfo;

const RECORD_SEP: u8 = 0x1e;
const GROUP_SEP: u8 = 0x1d;
const UNIT_SEP: u8 = 0x1f;

const GIT_LOG_FORMAT: &str =
    "%x1e%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%aI%x1f%cI%x1f%P%x1f%B%x1d";

#[derive(Debug, Default)]
pub struct GitPerson {
    pub name: String,
    pub email: String,
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct GitFileStat {
    pub additions: Option<u64>,
    pub deletions: Option<u64>,
    pub path: String,
}

#[derive(Debug, Default)]
#[allow(dead_code)]
pub struct GitCommit {
    pub sha: String,
    pub author: GitPerson,
    pub committer: GitPerson,
    pub author_time: String,
    pub committer_time: String,
    pub parents: Vec<String>,
    pub message: String,
    pub files: Vec<GitFileStat>,
    pub additions: u64,
    pub deletions: u64,
    /// Signature presence, type and claimed key. Filled in by the scanner
    /// from the raw commit object; unverified.
    pub signature: SignatureInfo,
    /// Committer time (Unix seconds) of the most recently committed parent.
    /// Filled in by the scanner on the scoring pass; `None` for a root commit
    /// or when no parent is in the repository.
    pub newest_parent_committer_ts: Option<i64>,
    /// Diff-stat rows under this commit that could not be parsed and were skipped.
    pub unparsed_lines: u64,
}

/// Which commits to read and how.
#[derive(Debug, Clone, Copy)]
pub struct LogOptions<'a> {
    pub repo: &'a str,
    pub since: Option<&'a str>,
    pub until: Option<&'a str>,
    pub all_branches: bool,
    /// Show what each merge commit itself introduced (`--diff-merges=remerge`).
    /// Without it git reports no files for merge commits.
    pub merge_diff: bool,
}

pub struct GitLogStream<R: BufRead> {
    reader: R,
    started: bool,
    done: bool,
    buffer: Vec<u8>,
}

impl<R: BufRead> GitLogStream<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            started: false,
            done: false,
            buffer: Vec::new(),
        }
    }
}

impl<R: BufRead> Iterator for GitLogStream<R> {
    type Item = Result<GitCommit>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        if !self.started {
            let mut preface = Vec::new();
            match self.reader.read_until(RECORD_SEP, &mut preface) {
                Ok(0) => {
                    self.done = true;
                    return None;
                }
                Ok(_) => {
                    self.started = true;
                }
                Err(err) => {
                    self.done = true;
                    return Some(Err(err.into()));
                }
            }
        }

        self.buffer.clear();
        match self.reader.read_until(RECORD_SEP, &mut self.buffer) {
            Ok(0) => {
                self.done = true;
                return None;
            }
            Ok(_) => {}
            Err(err) => {
                self.done = true;
                return Some(Err(err.into()));
            }
        }

        let has_trailing = self.buffer.last() == Some(&RECORD_SEP);
        if has_trailing {
            self.buffer.pop();
        } else {
            self.done = true;
        }

        if self.buffer.is_empty() {
            return self.next();
        }

        Some(parse_commit_record(&self.buffer))
    }
}

pub fn spawn_git_log(opts: &LogOptions) -> Result<Child> {
    let mut cmd = Command::new("git");
    // Explicit settings so the output does not depend on the user's git config:
    // plain paths, rename detection on, no signature verification output.
    cmd.arg("-c")
        .arg("core.quotePath=false")
        .arg("-C")
        .arg(opts.repo)
        .arg("log")
        .arg("--numstat")
        .arg("-M")
        .arg("--no-show-signature")
        .arg(format!("--pretty=format:{GIT_LOG_FORMAT}"))
        .arg("--no-color")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    if opts.merge_diff {
        cmd.arg("--diff-merges=remerge");
    }
    if opts.all_branches {
        cmd.arg("--all");
    }
    if let Some(since) = opts.since {
        cmd.arg("--since").arg(since);
    }
    if let Some(until) = opts.until {
        cmd.arg("--until").arg(until);
    }

    cmd.spawn().context("failed to spawn git log")
}

fn parse_commit_record(record: &[u8]) -> Result<GitCommit> {
    let group_index = record
        .iter()
        .position(|b| *b == GROUP_SEP)
        .context("missing commit header terminator")?;
    let (header, body) = record.split_at(group_index);
    let body = &body[1..];

    let header_str = String::from_utf8_lossy(header);
    let mut fields = header_str.split(char::from(UNIT_SEP));

    let sha = next_field(&mut fields, "sha")?.to_string();
    let author_name = next_field(&mut fields, "author_name")?.to_string();
    let author_email = next_field(&mut fields, "author_email")?.to_string();
    let committer_name = next_field(&mut fields, "committer_name")?.to_string();
    let committer_email = next_field(&mut fields, "committer_email")?.to_string();
    let author_time = next_field(&mut fields, "author_time")?.to_string();
    let committer_time = next_field(&mut fields, "committer_time")?.to_string();
    let parents = next_field(&mut fields, "parents")?
        .split_whitespace()
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string())
        .collect::<Vec<_>>();
    let message = next_field(&mut fields, "message")?;
    let message = message.trim_end_matches(|c| c == '\n' || c == '\r').to_string();

    let mut files = Vec::new();
    let mut additions = 0u64;
    let mut deletions = 0u64;

    let mut unparsed_lines = 0u64;
    let body_str = String::from_utf8_lossy(body);
    for line in body_str.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }

        // A row git prints here that is not a diff-stat row is skipped and
        // counted. Failing instead would abort the whole scan on one odd line.
        let Some((additions_value, deletions_value, path)) = parse_numstat_row(line) else {
            unparsed_lines += 1;
            continue;
        };

        if let Some(value) = additions_value {
            additions += value;
        }
        if let Some(value) = deletions_value {
            deletions += value;
        }

        files.push(GitFileStat {
            additions: additions_value,
            deletions: deletions_value,
            path,
        });
    }

    Ok(GitCommit {
        sha,
        author: GitPerson {
            name: author_name,
            email: author_email,
        },
        committer: GitPerson {
            name: committer_name,
            email: committer_email,
        },
        author_time,
        committer_time,
        parents,
        message,
        files,
        additions,
        deletions,
        signature: SignatureInfo::default(),
        newest_parent_committer_ts: None,
        unparsed_lines,
    })
}

/// Parse one `additions<TAB>deletions<TAB>path` row. Binary files use `-`.
fn parse_numstat_row(line: &str) -> Option<(Option<u64>, Option<u64>, String)> {
    let mut parts = line.splitn(3, '\t');
    let additions = parse_numstat_value(parts.next()?)?;
    let deletions = parse_numstat_value(parts.next()?)?;
    let path = parts.next()?;
    if path.is_empty() {
        return None;
    }
    Some((additions, deletions, rename_destination(path)))
}

fn parse_numstat_value(value: &str) -> Option<Option<u64>> {
    if value == "-" {
        Some(None)
    } else {
        value.parse::<u64>().ok().map(Some)
    }
}

/// Resolve git's rename notation to the path the file has after the commit.
///
/// With rename detection on, git prints `old => new`, or
/// `prefix{old => new}suffix` when the two paths share ends. Either side of
/// the braces may be empty (`a/{ => sub}/f`, `a/{sub => }/f`).
pub(crate) fn rename_destination(path: &str) -> String {
    const ARROW: &str = " => ";
    if let (Some(open), Some(close)) = (path.find('{'), path.rfind('}'))
        && open < close
        && let Some((_, new)) = path[open + 1..close].split_once(ARROW)
    {
        let joined = format!("{}{}{}", &path[..open], new, &path[close + 1..]);
        // An empty side leaves a doubled or leading separator behind.
        return joined.replace("//", "/").trim_start_matches('/').to_string();
    }
    match path.split_once(ARROW) {
        Some((_, new)) => new.to_string(),
        None => path.to_string(),
    }
}

fn next_field<'a>(fields: &mut impl Iterator<Item = &'a str>, name: &str) -> Result<&'a str> {
    fields
        .next()
        .with_context(|| format!("missing {name} field"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_commit_with_numstat() {
        let data = [
            RECORD_SEP,
            b'a',
            UNIT_SEP,
            b'A',
            UNIT_SEP,
            b'a',
            UNIT_SEP,
            b'C',
            UNIT_SEP,
            b'c',
            UNIT_SEP,
            b'1',
            UNIT_SEP,
            b'2',
            UNIT_SEP,
            b'p',
            UNIT_SEP,
            b'm',
            GROUP_SEP,
            b'\n',
            b'1',
            b'\t',
            b'2',
            b'\t',
            b's',
            b'.',
            b'r',
            b's',
            b'\n',
        ];

        let mut stream = GitLogStream::new(Cursor::new(data.to_vec()));
        let commit = stream.next().unwrap().unwrap();

        assert_eq!(commit.sha, "a");
        assert_eq!(commit.author.name, "A");
        assert_eq!(commit.author.email, "a");
        assert_eq!(commit.committer.name, "C");
        assert_eq!(commit.committer.email, "c");
        assert_eq!(commit.author_time, "1");
        assert_eq!(commit.committer_time, "2");
        assert_eq!(commit.parents, vec!["p"]);
        assert_eq!(commit.message, "m");
        assert_eq!(commit.additions, 1);
        assert_eq!(commit.deletions, 2);
        assert_eq!(commit.files.len(), 1);
        assert_eq!(commit.files[0].path, "s.rs");
    }

    #[test]
    fn parses_binary_numstat() {
        let data = [
            RECORD_SEP,
            b's',
            UNIT_SEP,
            b'a',
            UNIT_SEP,
            b'b',
            UNIT_SEP,
            b'c',
            UNIT_SEP,
            b'd',
            UNIT_SEP,
            b'1',
            UNIT_SEP,
            b'2',
            UNIT_SEP,
            UNIT_SEP,
            b'm',
            GROUP_SEP,
            b'\n',
            b'-',
            b'\t',
            b'-',
            b'\t',
            b'b',
            b'i',
            b'n',
            b'.',
            b'p',
            b'n',
            b'g',
            b'\n',
        ];

        let mut stream = GitLogStream::new(Cursor::new(data.to_vec()));
        let commit = stream.next().unwrap().unwrap();

        assert_eq!(commit.additions, 0);
        assert_eq!(commit.deletions, 0);
        assert_eq!(commit.files.len(), 1);
        assert_eq!(commit.files[0].additions, None);
        assert_eq!(commit.files[0].deletions, None);
        assert_eq!(commit.files[0].path, "bin.png");
    }

    fn record(body: &str) -> Vec<u8> {
        let mut data = vec![RECORD_SEP];
        data.extend_from_slice(b"sha\x1fA\x1fa@x\x1fC\x1fc@x\x1f1\x1f2\x1fp1 p2\x1fmsg");
        data.push(GROUP_SEP);
        data.push(b'\n');
        data.extend_from_slice(body.as_bytes());
        data
    }

    #[test]
    fn rename_destination_resolves_git_notation() {
        // Plain paths are untouched.
        assert_eq!(rename_destination("src/main.rs"), "src/main.rs");
        assert_eq!(rename_destination("weird{name}.txt"), "weird{name}.txt");
        // No shared prefix or suffix.
        assert_eq!(rename_destination("old.txt => new.txt"), "new.txt");
        assert_eq!(
            rename_destination("scripts/check.yml => .github/workflows/check.yml"),
            ".github/workflows/check.yml"
        );
        // Shared prefix and/or suffix.
        assert_eq!(
            rename_destination("src/{signals.rs => signals/ownership.rs}"),
            "src/signals/ownership.rs"
        );
        assert_eq!(rename_destination("a/{b => c}/d.txt"), "a/c/d.txt");
        assert_eq!(rename_destination("{old => new}/file.rs"), "new/file.rs");
        // Empty sides.
        assert_eq!(rename_destination("a/{ => sub}/f.rs"), "a/sub/f.rs");
        assert_eq!(rename_destination("a/{sub => }/f.rs"), "a/f.rs");
        assert_eq!(rename_destination("{ => x}/f.rs"), "x/f.rs");
        assert_eq!(rename_destination("{x => }/f.rs"), "f.rs");
    }

    #[test]
    fn renamed_file_is_recorded_at_its_new_path() {
        let data = record("0\t0\t{scripts => .github/workflows}/check.yml\n");
        let commit = GitLogStream::new(Cursor::new(data)).next().unwrap().unwrap();

        assert_eq!(commit.files.len(), 1);
        assert_eq!(commit.files[0].path, ".github/workflows/check.yml");
        assert_eq!(commit.parents, vec!["p1", "p2"]);
        assert_eq!(commit.unparsed_lines, 0);
    }

    #[test]
    fn unparseable_rows_are_skipped_and_counted() {
        let data = record("3\t1\tsrc/a.rs\nthis is not a numstat row\nx\ty\tz\n-\t-\tbin.dat\n");
        let commit = GitLogStream::new(Cursor::new(data)).next().unwrap().unwrap();

        assert_eq!(commit.files.len(), 2);
        assert_eq!(commit.files[0].path, "src/a.rs");
        assert_eq!(commit.files[1].path, "bin.dat");
        assert_eq!(commit.additions, 3);
        assert_eq!(commit.deletions, 1);
        assert_eq!(commit.unparsed_lines, 2);
    }
}
