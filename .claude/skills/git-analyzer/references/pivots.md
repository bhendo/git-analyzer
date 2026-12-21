# Pivots: tested commands

Commands for slicing a report and for looking at commits in git. Each was run against a real report before being written here.

Conventions: `REPO` is the clone, `scan.json` is the ranked report, `all.json` is the full dump (`--threshold 0 --top 100000000`). All git commands here only read.

## Contents

- [Slicing a report with jq](#slicing-a-report-with-jq)
- [Looking at a commit in git](#looking-at-a-commit-in-git)
- [Who works where](#who-works-where)
- [Verifying a signature](#verifying-a-signature)
- [Commits that are on no ref](#commits-that-are-on-no-ref)

## Slicing a report with jq

Ranked commits, one per line (score, commit, time, author, signature kind, signals):

```bash
jq -r '.suspicious[] | [(.score*100|round/100), .sha[0:10], .ts, .author.email, .signature.kind, ([.signals[].signal_type]|unique|join(","))] | @tsv' scan.json
```

Every signal on one commit, with the numbers behind it:

```bash
jq -r --arg sha ABCDEF1234 '.suspicious[] | select(.sha|startswith($sha)) | .signals[] | "\(.weight)\t\(.signal_type)\t\(.value)"' all.json
```

Everything the report holds about one commit:

```bash
jq --arg sha ABCDEF1234 '.suspicious[] | select(.sha|startswith($sha))' all.json
```

Commits that reached the threshold on one kind of evidence and were held back from the ranked report (highest first):

```bash
jq -r '[.suspicious[] | select(.score >= 3 and (.signal_kinds|length) == 1)] | sort_by(-.score) | .[] | [(.score*100|round/100), .sha[0:10], .ts, .author.email, .signal_kinds[0], ([.signals[].signal_type]|unique|join(","))] | @tsv' all.json
```

Copies of one change across branches (the original, then each copy with its committer and commit date):

```bash
jq -r --arg sha ABCDEF1234 '(.suspicious[] | select(.sha|startswith($sha))) as $o | $o, (.suspicious[] | select(.copy_of == $o.sha)) | [.sha[0:10], .committer_ts, .committer.email, (.copy_of // "original")[0:10]] | @tsv' all.json
```

All commits carrying one signal type:

```bash
jq -r --arg t unsigned_commit_anomaly '.suspicious[] | select(any(.signals[]; .signal_type==$t)) | [.sha[0:10], .ts, .author.email, .committer.email, (.score*100|round/100)] | @tsv' all.json
```

Commits in a date range (compare on the date part of `ts`; scan the whole history, then filter):

```bash
jq -r --arg from 2025-03-01 --arg to 2025-03-31 '.suspicious[] | select(.ts[0:10] >= $from and .ts[0:10] <= $to) | [(.score*100|round/100), .sha[0:10], .ts, .author.email] | @tsv' all.json
```

Authors with flagged commits (email, total commits, flagged commits, highest score, signal counts):

```bash
jq -r '.actors[] | [.canonical_email, .total_commits, .suspicious_commit_count, (.max_commit_score*100|round/100), (.signal_counts|to_entries|map("\(.key)=\(.value)")|join(","))] | @tsv' scan.json
```

Every signing key in the report and who used it (a key under two identities, or an identity with two keys, is worth a look):

```bash
jq -r '[.suspicious[] | select(.signature.key != null) | {key: .signature.key, who: "\(.author.name) <\(.author.email)>"}] | group_by(.key)[] | "\(length)\t\(.[0].key[-16:])\t\(map(.who)|unique|join("; "))"' all.json
```

The full key for one commit, for comparison with a key list:

```bash
jq -r --arg sha ABCDEF1234 '.suspicious[] | select(.sha|startswith($sha)) | .signature.key' all.json
```

Scan settings and counters:

```bash
jq '.scan, .stats' all.json
```

## Looking at a commit in git

Both identities, both dates, and the files touched:

```bash
git -C REPO show --no-mailmap --stat --format=fuller SHA
```

The diff:

```bash
git -C REPO show --no-mailmap SHA
```

What a merge commit itself changed, beyond a clean automatic merge:

```bash
git -C REPO show --no-mailmap --remerge-diff SHA
```

A merge of three or more parents, compared with each parent in turn (the tool cannot inspect these):

```bash
git -C REPO show --no-mailmap -m --stat SHA
```

The raw commit object, including the signature block:

```bash
git -C REPO cat-file -p SHA
```

Which branches and tags contain it:

```bash
git -C REPO branch -a --contains SHA
git -C REPO tag --contains SHA
```

All four identity fields and both timestamps for every commit naming an identity (tab-separated):

```bash
git -C REPO log --no-mailmap --all --format='%h%x09%an%x09%ae%x09%cn%x09%ce%x09%aI%x09%cI' | grep -i -F 'IDENTITY'
```

## Who works where

Who has committed to a directory, by count:

```bash
git -C REPO log --no-mailmap --all --format='%an <%ae>' -- DIR | sort | uniq -c | sort -rn
```

When an identity first touched a directory:

```bash
git -C REPO log --no-mailmap --all --reverse --format='%h %aI %an <%ae>' --author='EMAIL' -- DIR | head -1
```

## Verifying a signature

The report's signature data is read from the commit and not checked. To check a commit, git needs to know which key to trust.

**SSH signatures.** Put the key you believe belongs to the person in an allowed-signers file, one line of `<email> <key type> <base64 key>`, then:

```bash
printf '%s %s\n' 'person@example.com' 'ssh-ed25519 AAAA...' > /ABS/OUT/allowed_signers
git -C REPO -c gpg.ssh.allowedSignersFile=/ABS/OUT/allowed_signers verify-commit SHA
```

Give the file as an absolute path. `git -C` changes directory first, so a relative path is looked up inside the repository, is not found, and every signed commit then reads as "signed by an unlisted key".

Reading the result:

- `Good "git" signature for person@example.com with ED25519 key SHA256:...`: signed with a listed key. The email shown is the label from your file, not something read from the commit.
- `Good "git" signature with ED25519 key SHA256:...` followed by `No principal matched.`: validly signed, but by a key that is not in your file. This is what a commit signed with someone else's key looks like.
- No output and a non-zero exit: the commit has no signature.

Where the trusted key comes from decides what the check proves. A key taken from the person's other commits only shows consistency: with no registered key list, report a "No principal matched" commit as validly signed by a key that is not this identity's usual one, and say where the usual key came from. A key from the account's registered signing keys at the hosting provider shows more. Getting that list is a network lookup: ask the user first.

Status for many commits at once (`G` good and listed, `U` good but unlisted key, `N` none):

```bash
git -C REPO -c gpg.ssh.allowedSignersFile=/ABS/OUT/allowed_signers log --no-mailmap --all --format='%G? %h %aI %an <%ae>' 2>/dev/null
```

Two ways this misleads:

- Without an allowed-signers file git reports every SSH-signed commit as `N`. Always pass the file.
- If commits you expect to be `G` all show `U`, git did not find the file or the key on its line is incomplete. Check the path is absolute and the line holds the full `<type> <base64>` key, then rerun one `verify-commit` to see the error.

`G` says the commit was signed by a key in your file. It does not compare the email on that line with the commit's author or committer: git prints back whatever label you wrote. So also check that the commit's claimed identity is the one that key belongs to.

**PGP signatures.** `git -C REPO verify-commit SHA` needs the signer's public key in the local gpg keyring. Without it, `git -C REPO log --no-mailmap -1 --format='%G? %GK' SHA` still prints the key ID (`E` means the key is not available to check). Importing a key from a key server is a network lookup: ask the user first.

## Commits that are on no ref

A scan covers commits reachable from branches, tags and other refs. Commits removed by a force-push may still be in the object store:

```bash
git -C REPO fsck --unreachable --no-reflogs 2>/dev/null | grep '^unreachable commit'
```

A fresh clone usually does not contain them. The hosting provider may still have them, along with the push that removed them. Any found here can be read with `git show`, but they are not in the report.
