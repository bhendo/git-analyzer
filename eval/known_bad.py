# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Score commits that are documented as malicious, and show where they rank.

Run it with uv:

    uv run eval/known_bad.py run                    # fast cases
    uv run eval/known_bad.py run --slow             # plus php-src (minutes)
    uv run eval/known_bad.py run --out after.json   # keep the numbers
    uv run eval/known_bad.py compare eval/results/before.json after.json

For every case in eval/known_bad.toml the script makes sure a bare clone is in
the cache, points it at the pinned commit, and runs the analyzer twice: once
with default settings (what a user would see) and once listing every commit
(to rank the labelled ones).

A labelled commit that carries `tag` in the manifest is on no ref today. The
script fetches it by hash and points that tag at it again, so the case is
scanned in the ref state the attack left, rebuilt from the published list.

It reports. It does not assert: a labelled commit that the tool misses is a
result to read, not a test failure. A repository that can no longer be cloned
is reported as unavailable and the run goes on.

Safety: repositories are cloned bare, so no file from them is ever written to
disk as a file, and the only programs run against them are `git` and the
analyzer. The user's git configuration is switched off for every command.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = Path(__file__).resolve().parent / "known_bad.toml"
DEFAULT_CACHE = ROOT / "target" / "known-bad"
DEFAULT_BIN = ROOT / "target" / "release" / "git-analyzer"
LIST_EVERYTHING = ["--threshold", "0", "--top", "100000000", "--min-signal-kinds", "0"]
ROLES = {"payload", "enabling", "forged"}
# A case with more labelled commits than this is printed in groups.
GROUP_ABOVE = 12


class CaseUnavailable(Exception):
    """The repository, or the commit a case is pinned to, can no longer be fetched."""


def load_manifest() -> dict:
    """The manifest, with per-case defaults filled in and every entry checked."""
    manifest = tomllib.loads(MANIFEST.read_text())
    names = set()
    for case in manifest["case"]:
        name = case["name"]
        if name in names:
            raise SystemExit(f"{MANIFEST.name}: case {name} is listed twice")
        names.add(name)
        case.setdefault("incident", name)
        defaults = case.get("default", {})
        shas = set()
        for entry in case["commit"]:
            for key in ("role", "note", "source"):
                if key not in entry:
                    if key not in defaults:
                        raise SystemExit(
                            f"{MANIFEST.name}: {name}: a commit has no {key} and the case gives no default"
                        )
                    entry[key] = defaults[key]
            sha = entry.get("sha", "")
            if not re.fullmatch(r"[0-9a-f]{40}", sha):
                raise SystemExit(f"{MANIFEST.name}: {name}: {sha!r} is not a full commit hash")
            if sha in shas:
                raise SystemExit(f"{MANIFEST.name}: {name}: {sha} is listed twice")
            shas.add(sha)
            if entry["role"] not in ROLES:
                raise SystemExit(f"{MANIFEST.name}: {name}: unknown role {entry['role']!r}")
            if "tag" in entry and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", entry["tag"]):
                raise SystemExit(f"{MANIFEST.name}: {name}: {entry['tag']!r} is not a plain tag name")
    return manifest


def isolated_env() -> dict[str, str]:
    """The environment for every child process: no user or system git config."""
    env = dict(os.environ)
    env.update(
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_CONFIG_SYSTEM="/dev/null",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TERMINAL_PROMPT="0",
    )
    env.pop("GIT_DIR", None)
    env.pop("GIT_WORK_TREE", None)
    return env


def git(repo: Path | None, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    cmd = ["git"]
    if repo is not None:
        cmd += ["-C", str(repo)]
    cmd += list(args)
    return subprocess.run(cmd, env=isolated_env(), capture_output=True, text=True, check=check)


def has_commit(repo: Path, sha: str) -> bool:
    return git(repo, "cat-file", "-e", f"{sha}^{{commit}}", check=False).returncode == 0


def ensure_clone(case: dict, cache: Path) -> Path:
    """A bare clone of the case's repository, with HEAD at the pinned commit."""
    repo = cache / f"{case['name']}.git"
    if not repo.exists():
        cache.mkdir(parents=True, exist_ok=True)
        print(f"  cloning {case['url']} (bare) ...", file=sys.stderr)
        # A case that is only scanned from its pinned commit needs one branch.
        scope = [] if case.get("all_branches") else ["--single-branch"]
        done = git(None, "clone", "--quiet", "--bare", *scope, case["url"], str(repo), check=False)
        if done.returncode != 0:
            shutil.rmtree(repo, ignore_errors=True)
            reason = (done.stderr.strip().splitlines() or ["git clone failed"])[-1]
            if "could not read Username" in reason:
                # What an anonymous clone of a deleted or private repository says.
                reason = "the repository is gone or private"
            raise CaseUnavailable(f"cannot clone {case['url']}: {reason}")
    if git(repo, "rev-parse", "--is-bare-repository", check=False).stdout.strip() != "true":
        raise SystemExit(f"{repo} is not a bare clone; refusing to use it")
    if not has_commit(repo, case["pin"]):
        print("  pinned commit missing from the cache, fetching ...", file=sys.stderr)
        git(repo, "fetch", "--quiet", "origin", "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*", check=False)
    if not has_commit(repo, case["pin"]):
        raise CaseUnavailable(f"pinned commit {case['pin']} is not in {case['url']}")
    # Scan history as of the pin, wherever the branch has moved since.
    git(repo, "update-ref", "--no-deref", "HEAD", case["pin"])
    restore_attack_tags(repo, case)
    return repo


def restore_attack_tags(repo: Path, case: dict) -> None:
    """Point each tag named in the manifest at its labelled commit again.

    These commits were pushed under existing tags and are on no ref now that
    the tags are gone. Fetching one by hash brings in commit, tree and blob
    objects only; nothing is checked out.
    """
    tagged = [entry for entry in case["commit"] if entry.get("tag")]
    missing = [entry["sha"] for entry in tagged if not has_commit(repo, entry["sha"])]
    if missing:
        print(f"  fetching {len(missing)} labelled commits by hash ...", file=sys.stderr)
        if git(repo, "fetch", "--quiet", "origin", *missing, check=False).returncode != 0:
            # One hash the server no longer has fails the whole request.
            for sha in missing:
                git(repo, "fetch", "--quiet", "origin", sha, check=False)
    for entry in tagged:
        if has_commit(repo, entry["sha"]):
            git(repo, "update-ref", f"refs/tags/{entry['tag']}", entry["sha"])
        else:
            print(f"  {entry['sha'][:8]} is no longer served by {case['url']}", file=sys.stderr)


def refs_fingerprint(repo: Path) -> str:
    """Identifies the set of refs an --all-branches run saw."""
    listing = git(repo, "for-each-ref", "--format=%(objectname) %(refname)").stdout
    return hashlib.sha256(listing.encode()).hexdigest()[:12]


def supports_flag(binary: Path, flag: str) -> bool:
    out = subprocess.run([str(binary), "scan", "--help"], capture_output=True, text=True)
    return flag in out.stdout


def run_analyzer(binary: Path, repo: Path, extra: list[str]) -> tuple[dict, float]:
    cmd = [str(binary), "scan", "--repo", str(repo), "--no-progress", *extra]
    started = time.monotonic()
    out = subprocess.run(cmd, env=isolated_env(), capture_output=True)
    seconds = time.monotonic() - started
    if out.returncode != 0:
        raise SystemExit(f"analyzer failed ({' '.join(cmd)}):\n{out.stderr.decode(errors='replace')}")
    return json.loads(out.stdout), seconds


def measure(binary: Path, repo: Path, case: dict, extra: list[str], list_all: list[str]) -> dict:
    # The two runs only read the repository, so they can share the clock.
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        default_run = pool.submit(run_analyzer, binary, repo, extra)
        full_run = pool.submit(run_analyzer, binary, repo, extra + list_all)
        default_report, default_seconds = default_run.result()
        full_report, _ = full_run.result()

    reported = {c["sha"] for c in default_report["suspicious"]}
    scores = sorted((c["score"] for c in full_report["suspicious"]), reverse=True)
    by_sha = {c["sha"]: c for c in full_report["suspicious"]}
    scanned = full_report["stats"]["scanned_commits"]
    threshold = default_report["scan"].get("threshold", 3.0)
    min_kinds = default_report["scan"].get("min_signal_kinds", 1)

    def passes(commit: dict) -> bool:
        """The tool's own reporting rule, applied to the full listing."""
        kinds = commit.get("signal_kinds")
        return commit["score"] >= threshold and (kinds is None or len(kinds) >= min_kinds)

    # The default report lists only its highest scores, so positions in it are
    # worked out from the full listing.
    reported_scores = [c["score"] for c in full_report["suspicious"] if passes(c)]
    if len(reported_scores) != default_report["stats"]["suspicious_count"]:
        print(
            f"  warning: {len(reported_scores)} commits pass the reporting rule in the full listing, "
            f"the default run reported {default_report['stats']['suspicious_count']}",
            file=sys.stderr,
        )

    labelled = {}
    for entry in case["commit"]:
        sha = entry["sha"]
        commit = by_sha.get(sha)
        if commit is None:
            labelled[sha] = {"role": entry["role"], "found": False}
            continue
        # With --all-branches a change that sits on several branches is scored
        # once, on its oldest commit. If the labelled commit is one of the
        # later copies, the change is judged by where it was scored.
        scored_on = None
        if commit.get("copy_of") in by_sha:
            scored_on = commit["copy_of"]
            commit = by_sha[scored_on]
        score = commit["score"]
        higher = sum(1 for s in scores if s > score)
        at_least = sum(1 for s in scores if s >= score)
        labelled[sha] = {
            "role": entry["role"],
            "found": True,
            "score": round(score, 3),
            # Types and weights only: signal values can hold email addresses.
            "signals": sorted(
                ({"type": s["signal_type"], "weight": round(s["weight"], 3)} for s in commit["signals"]),
                key=lambda s: s["type"],
            ),
            # Among every commit, by score alone.
            "rank_best": higher + 1,
            "rank_worst": at_least,
            # Among the commits the tool reports: where an analyst reading
            # the report from the top would meet it. Ties give a range.
            "report_best": sum(1 for s in reported_scores if s > score) + 1 if passes(commit) else None,
            "report_worst": sum(1 for s in reported_scores if s >= score) if passes(commit) else None,
            "in_default_report": commit["sha"] in reported,
            "scored_on": scored_on,
        }

    return {
        "scanned": scanned,
        # What a default run reports: commits passing the tool's own rule.
        "reported": default_report["stats"]["suspicious_count"],
        "listed": len(default_report["suspicious"]),
        # The summed score alone, whatever rule the tool applies on top.
        "score_at_threshold": sum(1 for s in scores if s >= threshold),
        "threshold": threshold,
        "seconds": round(default_seconds, 1),
        "labelled": labelled,
    }


def cmd_run(args: argparse.Namespace) -> None:
    binary = Path(args.bin).resolve()
    if not binary.exists():
        raise SystemExit(f"{binary} not found; build it with `cargo build --release`")
    cache = Path(args.cache).resolve()
    manifest = load_manifest()
    # Older builds do not know the flag that switches the reporting rule off.
    list_all = LIST_EVERYTHING if supports_flag(binary, "--min-signal-kinds") else LIST_EVERYTHING[:4]

    result = {
        "label": args.label,
        "binary_schema": None,
        "cases": {},
    }
    for case in manifest["case"]:
        if args.case and case["name"] not in args.case:
            continue
        if case.get("tier") == "slow" and not args.slow and not args.case:
            print(f"{case['name']}: skipped (slow; pass --slow)", file=sys.stderr)
            continue
        print(f"{case['name']}:", file=sys.stderr)
        entry = {
            "pin": case["pin"],
            "incident": case["incident"],
            # True when the script pointed tags at labelled commits before scanning.
            "rebuilt_tags": any(commit.get("tag") for commit in case["commit"]),
            "variants": {},
        }
        result["cases"][case["name"]] = entry
        try:
            repo = ensure_clone(case, cache)
        except CaseUnavailable as err:
            print(f"  unavailable: {err}", file=sys.stderr)
            entry["error"] = str(err)
            continue
        if case.get("head", True):
            entry["variants"]["head"] = measure(binary, repo, case, [], list_all)
        if case.get("all_branches"):
            entry["variants"]["all_branches"] = measure(binary, repo, case, ["--all-branches"], list_all)
            entry["variants"]["all_branches"]["refs_fingerprint"] = refs_fingerprint(repo)

    print_result(result, manifest)
    print_summary(result)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        print(f"\nwrote {out}", file=sys.stderr)


def describe_rank(entry: dict) -> str:
    if entry["rank_best"] == entry["rank_worst"]:
        return str(entry["rank_best"])
    return f"{entry['rank_best']}-{entry['rank_worst']}"


def verdict(entry: dict) -> str:
    if not entry["found"]:
        return "absent"
    if entry["in_default_report"]:
        return "REPORTED"
    # Passes the rule, but the report lists only its highest scores.
    return "cut off" if entry.get("report_best") else "missed"


def describe_place(entry: dict, data: dict) -> str:
    """Where an analyst would meet the commit."""
    if entry.get("report_best"):
        best, worst = entry["report_best"], entry["report_worst"]
        place = str(best) if best == worst else f"{best}-{worst}"
        return f"position {place} of {data['reported']:,} reported"
    return f"rank {describe_rank(entry)} of {data['scanned']:,} by score"


def describe_signals(entry: dict) -> str:
    if not entry["signals"]:
        return "none"
    return ", ".join(f"{s['type']} {s['weight']:g}" for s in entry["signals"])


def print_grouped(data: dict, notes: dict) -> None:
    """One block for every set of labelled commits that scored alike."""
    groups: dict[tuple, list[str]] = {}
    for sha, entry in data["labelled"].items():
        if entry["found"]:
            key = (
                entry["role"],
                verdict(entry),
                entry["score"],
                describe_signals(entry),
                describe_place(entry, data),
                bool(entry.get("scored_on")),
            )
        else:
            key = (entry["role"], "absent", None, "", "not in this history", False)
        groups.setdefault(key, []).append(sha)
    for (role, outcome, score, signals, place, copies), shas in groups.items():
        scored = "" if score is None else f"score {score:<5g} "
        print(f"  {len(shas):>3} commit{'s' if len(shas) != 1 else ' '}  {role:<8} {outcome:<8} {scored}{place}")
        if signals:
            print(f"            {signals}")
        more = f" and {len(shas) - 6} more" if len(shas) > 6 else ""
        print(f"            {', '.join(sha[:8] for sha in shas[:6])}{more}")
        shared = {notes.get(sha, "") for sha in shas}
        if len(shared) == 1:
            print(f"            {shared.pop()}")
        if copies:
            print("            copies; each change was scored on an older commit with the same content")


def tally(result: dict) -> dict[str, dict]:
    """Per incident: histories, labelled commits and their outcomes.

    A case scanned two ways is counted on the first: from the pin alone,
    unless the case has no such run.
    """
    incidents: dict[str, dict] = {}
    for name, case in result["cases"].items():
        row = incidents.setdefault(
            case.get("incident", name),
            {
                "histories": 0,
                "unavailable": 0,
                "labelled": 0,
                "REPORTED": 0,
                "cut off": 0,
                "missed": 0,
                "absent": 0,
                "rebuilt": False,
            },
        )
        row["rebuilt"] = row["rebuilt"] or bool(case.get("rebuilt_tags"))
        if not case["variants"]:
            row["unavailable"] += 1
            continue
        row["histories"] += 1
        for entry in next(iter(case["variants"].values()))["labelled"].values():
            row["labelled"] += 1
            row[verdict(entry)] += 1
    return incidents


def print_summary(result: dict) -> None:
    incidents = tally(result)
    if not incidents:
        return
    counted = [key for key in next(iter(incidents.values())) if key != "rebuilt"]
    print("\nSummary, by incident (a case scanned two ways counts on its first scan)")
    print(f"  {'incident':<34} {'histories':>9} {'labelled':>9} {'reported':>9} {'cut off':>8} {'missed':>7}")

    def line(label: str, row: dict) -> None:
        extra = "".join(
            f"   {row[key]} {text}"
            for key, text in (("absent", "not in history"), ("unavailable", "unavailable"))
            if row[key]
        )
        print(
            f"  {label:<34} {row['histories']:>9} {row['labelled']:>9} {row['REPORTED']:>9} "
            f"{row['cut off']:>8} {row['missed']:>7}{extra}"
        )

    # Two totals, never one: a commit reported under a tag the script put
    # back is not a commit a scan of today's repository would report.
    for rebuilt, title in ((False, "as they are today"), (True, "tags rebuilt")):
        rows = {incident: row for incident, row in incidents.items() if row["rebuilt"] == rebuilt}
        if not rows:
            continue
        for incident, row in rows.items():
            line(incident, row)
        total = {key: sum(row[key] for row in rows.values()) for key in counted}
        line(f"= {title}, {len(rows)} incident{'s' if len(rows) != 1 else ''}", total)
    if any(row["rebuilt"] for row in incidents.values()):
        print("  tags rebuilt: scanned with every ref, after the hijacked tags were pointed at the labelled commits again")


def print_result(result: dict, manifest: dict) -> None:
    notes = {c["sha"]: c["note"] for case in manifest["case"] for c in case["commit"]}
    for name, case in result["cases"].items():
        if case.get("error"):
            print(f"\n{name}  UNAVAILABLE: {case['error']}")
        for variant, data in case["variants"].items():
            share = 100.0 * data["reported"] / data["scanned"] if data["scanned"] else 0.0
            print(
                f"\n{name} [{variant}]  {data['scanned']:,} commits, "
                f"{data['reported']:,} reported ({share:.1f}%), {data['seconds']}s"
            )
            if len(data["labelled"]) > GROUP_ABOVE:
                print_grouped(data, notes)
                continue
            for sha, entry in data["labelled"].items():
                if not entry["found"]:
                    print(f"  {sha[:8]}  {entry['role']:<8} not in this history")
                    continue
                print(
                    f"  {sha[:8]}  {entry['role']:<8} {verdict(entry):<8} score {entry['score']:<5g} "
                    f"{describe_place(entry, data)}"
                )
                print(f"            {describe_signals(entry)}")
                print(f"            {notes.get(sha, '')}")
                if entry.get("scored_on"):
                    print(f"            a copy; the change was scored on {entry['scored_on'][:8]}")


def cmd_compare(args: argparse.Namespace) -> None:
    before = json.loads(Path(args.before).read_text())
    after = json.loads(Path(args.after).read_text())
    print(f"before: {before.get('label') or args.before}")
    print(f"after:  {after.get('label') or args.after}")
    for name in before["cases"]:
        if name not in after["cases"]:
            continue
        for variant, old in before["cases"][name]["variants"].items():
            new = after["cases"][name]["variants"].get(variant)
            if new is None:
                continue
            print(
                f"\n{name} [{variant}]  reported {old['reported']:,} -> {new['reported']:,} "
                f"of {new['scanned']:,}"
            )
            added = [sha for sha in new["labelled"] if sha not in old["labelled"]]
            if added:
                print(f"  {len(added)} labelled commits are new in the second run and are not compared")
            # A long case shows only what moved.
            brief = len(old["labelled"]) > GROUP_ABOVE
            unchanged = 0
            for sha, was in old["labelled"].items():
                now = new["labelled"].get(sha)
                if now is None or not was["found"] or not now["found"]:
                    continue
                same = (verdict(was), was["score"], describe_place(was, old), describe_signals(was)) == (
                    verdict(now),
                    now["score"],
                    describe_place(now, new),
                    describe_signals(now),
                )
                if brief and same:
                    unchanged += 1
                    continue
                print(
                    f"  {sha[:8]}  {was['role']:<8} {verdict(was)} -> {verdict(now)}   "
                    f"score {was['score']:g} -> {now['score']:g}"
                )
                print(f"            was: {describe_place(was, old)}")
                print(f"            now: {describe_place(now, new)}")
                if describe_signals(was) != describe_signals(now):
                    print(f"            was: {describe_signals(was)}")
                    print(f"            now: {describe_signals(now)}")
            if unchanged:
                print(f"  {unchanged} labelled commits unchanged")
    only_new = [name for name in after["cases"] if name not in before["cases"]]
    if only_new:
        print(f"\nonly in the second run: {', '.join(only_new)}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Score commits documented as malicious and show where they rank.")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="scan the known-bad cases")
    run.add_argument("--bin", default=str(DEFAULT_BIN), help="analyzer binary to test")
    run.add_argument("--cache", default=str(DEFAULT_CACHE), help="where bare clones are kept")
    run.add_argument("--case", action="append", help="only this case (repeatable)")
    run.add_argument("--slow", action="store_true", help="include slow cases")
    run.add_argument("--out", help="write the numbers to this JSON file")
    run.add_argument("--label", default="", help="a name for this run, kept in the output")
    run.set_defaults(func=cmd_run)

    compare = sub.add_parser("compare", help="show what changed between two runs")
    compare.add_argument("before")
    compare.add_argument("after")
    compare.set_defaults(func=cmd_compare)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
