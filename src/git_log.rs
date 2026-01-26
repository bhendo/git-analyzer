use anyhow::{Context, Result, anyhow};
use std::io::BufRead;
use std::process::{Child, Command, Stdio};

const RECORD_SEP: u8 = 0x1e;
const GROUP_SEP: u8 = 0x1d;
const UNIT_SEP: u8 = 0x1f;

const GIT_LOG_FORMAT: &str =
    "%x1e%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%aI%x1f%cI%x1f%P%x1f%B%x1d";

#[derive(Debug)]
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

#[derive(Debug)]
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

pub fn spawn_git_log(
    repo: &str,
    since: Option<&str>,
    until: Option<&str>,
    all_branches: bool,
) -> Result<Child> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo)
        .arg("log")
        .arg("--numstat")
        .arg(format!("--pretty=format:{GIT_LOG_FORMAT}"))
        .arg("--no-color")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    if all_branches {
        cmd.arg("--all");
    }
    if let Some(since) = since {
        cmd.arg("--since").arg(since);
    }
    if let Some(until) = until {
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

    let body_str = String::from_utf8_lossy(body);
    for line in body_str.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }

        let mut parts = line.splitn(3, '\t');
        let add = parts.next().context("missing additions column")?;
        let del = parts.next().context("missing deletions column")?;
        let path = parts.next().context("missing path column")?;

        let additions_value = parse_numstat_value(add)
            .with_context(|| format!("invalid additions value: {add}"))?;
        let deletions_value = parse_numstat_value(del)
            .with_context(|| format!("invalid deletions value: {del}"))?;

        if let Some(value) = additions_value {
            additions += value;
        }
        if let Some(value) = deletions_value {
            deletions += value;
        }

        files.push(GitFileStat {
            additions: additions_value,
            deletions: deletions_value,
            path: path.to_string(),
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
    })
}

fn parse_numstat_value(value: &str) -> Result<Option<u64>> {
    if value == "-" {
        Ok(None)
    } else {
        Ok(Some(
            value.parse::<u64>().map_err(|err| anyhow!(err))?,
        ))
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
}
