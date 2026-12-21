# Identity pivot over a full git-analyzer report.
#
# Input:  a report made with `--threshold 0 --top 100000000`, so that every
#         commit is listed, not only the flagged ones.
# Args:   --arg needle <text>   matched case-insensitively as a substring of
#                               author name, author email, committer name and
#                               committer email.
# Output: plain text. Run through identity_pivot.sh.
#
# "Family" below means every identity that matches the needle, plus every
# identity that shares an exact name or an exact email with one of those.
# The second part is what finds a lookalike address under the same name.

def lc: ascii_downcase;

def ident: "\(.name) <\(.email)>";

# UTC offset recorded in an RFC 3339 timestamp, e.g. "+01:00".
def utc_offset: .[19:] | if . == "Z" or . == "" then "+00:00" else . end;

# Hour of day in UTC for an RFC 3339 timestamp with any offset.
def utc_hour:
  (.[11:13] | tonumber) as $h
  | (.[14:16] | tonumber) as $m
  | (utc_offset) as $o
  | ((($o[1:3] | tonumber) * 60 + ($o[4:6] | tonumber)) * (if $o[0:1] == "-" then -1 else 1 end)) as $shift
  | (((($h * 60 + $m - $shift) % 1440) + 1440) % 1440 / 60 | floor);

# Short, comparable form of a signing key.
def key_short:
  if . == null then "-"
  else (split(" ") | if length == 2 then "\(.[0]) ..\(.[1][-12:])" else .[0] end)
  end;

def signature_label: "\(.signature.kind) \(.signature.key | key_short)";

def pad($n): tostring | . + (" " * ([$n - length, 0] | max));

# [{key, count}] sorted by count descending, for a list of strings.
def tally: group_by(.) | map({key: .[0], count: length}) | sort_by(-.count, .key);

def tally_lines: tally | map("  \(.count | pad(6)) \(.key)");

def section($title; $lines):
  ["", $title, ("-" * ($title | length))] + (if ($lines | length) == 0 then ["  (none)"] else $lines end);

($needle | lc) as $n
| (.suspicious // []) as $all
| .stats.scanned_commits as $scanned

# Identities that match the needle directly.
| ([$all[] | .author, .committer
    | select((.name | lc | contains($n)) or (.email | lc | contains($n)))]
   | unique_by(ident)) as $direct
| ($direct | map(.name | select(. != "")) | unique) as $names
| ($direct | map(.email | select(. != "")) | unique) as $emails

| def in_family: (.name as $x | $names | index($x) != null) or (.email as $x | $emails | index($x) != null);

# Commits where a family identity is author or committer.
($all | map(select((.author | in_family) or (.committer | in_family)))) as $commits
| ($commits | map(select(.author | in_family))) as $authored

| (if ($all | length) < ($scanned // 0) then
     ["WARNING: this report lists \($all | length) of \($scanned) scanned commits.",
      "         Re-run the scan with --threshold 0 --top 100000000 for a complete pivot."]
   else [] end) as $warning

| ($commits | map(
    (if (.author | in_family) then "author     \(.author | ident)" else empty end),
    (if (.committer | in_family) then "committer  \(.committer | ident)" else empty end)
  )) as $roles

# Name <-> email pairings across the whole report, limited to the family.
| ([$all[] | .author, .committer | select(in_family)] | unique_by(ident)) as $family
| ($family | group_by(.name) | map(select(length > 1) | "  \(.[0].name)  ->  \(map(.email) | join(", "))")) as $name_to_emails
| ($family | group_by(.email) | map(select(length > 1) | "  \(.[0].email)  ->  \(map(.name) | join(", "))")) as $email_to_names

| ($commits | map(select((.author | ident) != (.committer | ident))
    | "author \(.author | ident)  /  committer \(.committer | ident)")) as $mismatches

# Signature and offset habits per authoring identity, with the minority groups.
| ($authored | group_by(.author | ident) | map(
    (.[0].author | ident) as $who
    | length as $total
    | (map(signature_label) | tally) as $sigs
    | (map(.ts | utc_offset) | tally) as $offsets
    | {who: $who, total: $total, sigs: $sigs, offsets: $offsets}
  )) as $habits

| ($habits | map(
    ["  \(.who)  (\(.total) authored)"]
    + (.sigs | map("    \(.count | pad(6)) \(.key)"))
  ) | add // []) as $signature_lines

| ($habits | map(
    ["  \(.who)"]
    + (.offsets | map("    \(.count | pad(6)) UTC\(.key)"))
  ) | add // []) as $offset_lines

| ($authored | map(.ts | utc_hour) | group_by(.) | map("  \(length | pad(6)) \(.[0] | tostring | if length == 1 then "0" + . else . end):00 UTC")) as $hour_lines

# Commits that break the identity's own habit: a signature group or an offset
# used in under 20% of that identity's commits, or author != committer.
| ($authored | map(
    . as $c
    | ($c.author | ident) as $who
    | ($habits[] | select(.who == $who)) as $h
    | ($h.sigs[] | select(.key == ($c | signature_label)) | .count) as $sig_count
    | ($h.offsets[] | select(.key == ($c.ts | utc_offset)) | .count) as $off_count
    | ([
        (if $h.total >= 5 and ($sig_count / $h.total) < 0.2 then "signature" else empty end),
        (if $h.total >= 5 and ($off_count / $h.total) < 0.2 then "offset" else empty end),
        (if ($c.author | ident) != ($c.committer | ident) then "committer" else empty end)
      ]) as $why
    | select($why | length > 0)
    | {c: $c, why: $why}
  ) | sort_by(.c.ts)) as $odd

# Commits authored under a family identity that has almost no history. There
# is no habit to compare against, so the tool scores these weakly.
| ($authored | map(
    . as $c
    | ($habits[] | select(.who == ($c.author | ident))) as $h
    | select($h.total < 5)
  ) | sort_by(.ts)) as $thin

| ($commits | map(select((.author | in_family | not) and (.committer | in_family)))) as $committer_only

| def commit_line: "  \(.sha[0:10])  \(.ts)  \(signature_label | pad(34))  score \(.score * 100 | round / 100)  [\([.signals[].signal_type] | unique | join(", "))]";

$warning
+ ["Identity pivot for \"\($needle)\"",
   "Commits naming a matching or related identity: \($commits | length) of \($all | length) in the report."]
+ section("Identities and roles (commits)"; $roles | tally_lines)
+ section("One name, several emails"; $name_to_emails)
+ section("One email, several names"; $email_to_names)
+ section("Author differs from committer"; $mismatches | tally_lines)
+ section("Signature kind and key, per authoring identity (unverified)"; $signature_lines)
+ section("UTC offset of the author timestamp, per authoring identity"; $offset_lines)
+ section("Hour of day in UTC, all authored commits"; $hour_lines)
+ section("Authored commits that break the identity's own habit"; $odd | map(
    (.c | commit_line) + "\n      differs in: \(.why | join(", "))   author: \(.c.author | ident)   committer: \(.c.committer | ident)"))
+ section("Authored commits under an identity with fewer than 5 commits"; $thin | map(
    commit_line + "\n      author: \(.author | ident)   committer: \(.committer | ident)"))
+ section("Commits where the identity is committer but not author"; $committer_only | sort_by(.ts) | map(
    commit_line + "\n      author: \(.author | ident)   committer: \(.committer | ident)"))
| .[]
