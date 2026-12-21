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

It reports. It does not assert: a labelled commit that the tool misses is a
result to read, not a test failure.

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
        git(None, "clone", "--quiet", "--bare", *scope, case["url"], str(repo))
    if not has_commit(repo, case["pin"]):
        print("  pinned commit missing from the cache, fetching ...", file=sys.stderr)
        git(repo, "fetch", "--quiet", "origin", "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*")
    if not has_commit(repo, case["pin"]):
        raise SystemExit(f"{case['name']}: pinned commit {case['pin']} is not in {case['url']}")
    if git(repo, "rev-parse", "--is-bare-repository").stdout.strip() != "true":
        raise SystemExit(f"{repo} is not a bare clone; refusing to use it")
    # Scan history as of the pin, wherever the branch has moved since.
    git(repo, "update-ref", "--no-deref", "HEAD", case["pin"])
    return repo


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
    manifest = tomllib.loads(MANIFEST.read_text())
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
        repo = ensure_clone(case, cache)
        variants = {"head": measure(binary, repo, case, [], list_all)}
        if case.get("all_branches"):
            variants["all_branches"] = measure(binary, repo, case, ["--all-branches"], list_all)
            variants["all_branches"]["refs_fingerprint"] = refs_fingerprint(repo)
        result["cases"][case["name"]] = {"pin": case["pin"], "variants": variants}

    print_result(result, manifest)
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


def print_result(result: dict, manifest: dict) -> None:
    notes = {c["sha"]: c["note"] for case in manifest["case"] for c in case["commit"]}
    for name, case in result["cases"].items():
        for variant, data in case["variants"].items():
            share = 100.0 * data["reported"] / data["scanned"] if data["scanned"] else 0.0
            print(
                f"\n{name} [{variant}]  {data['scanned']:,} commits, "
                f"{data['reported']:,} reported ({share:.1f}%), {data['seconds']}s"
            )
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
            for sha, was in old["labelled"].items():
                now = new["labelled"].get(sha)
                if now is None or not was["found"] or not now["found"]:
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
