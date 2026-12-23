# git-analyzer

<!-- dev-workflow:begin. /dev-workflow:adopt rewrites this block from the plugin, so change it there (github.com/bhendo/claude-plugins, plugins/dev-workflow). This project's own rules go in "Workflow Specifics" after the block. -->

## Delivery Workflow

This repo follows the [dev-workflow](https://github.com/bhendo/claude-plugins/tree/main/plugins/dev-workflow) delivery loop. Where the plugin is installed, `/dev-workflow:deliver` runs it; the rules below hold either way.

- Every change, however small, goes through the loop: file a GitHub issue (`gh issue create`), branch from `origin/main` in a worktree, implement with regression tests, bring the project notes up to date, simplify what changed (`/simplify`), pass the gate (see Workflow Specifics), open a PR that references the issue, and wait for review. Never merge a PR yourself
- Never commit to `main`. PRs merge with a merge commit, the only method the repo allows; the PR title becomes the commit's subject and the PR body its message. The `Protect main` ruleset rejects every direct push, with no bypass, so all changes, project notes included, go through a PR
- The PR body is the record of the change, and the only one: what changed and why, what was decided or left out, and how it was tested. There is no work log to keep beside it
- Branch names: `<type>/<issue-number>-<short-description>`, where type is `feature`, `bug`, `chore`, `refactor`, `docs`, etc. (e.g. `feature/42-add-dark-mode`, `bug/15-fix-save-crash`)
- One worktree per task: `claude -w <name>` (or EnterWorktree) checks out `origin/main` in `.claude/worktrees/<name>` on a `worktree-<name>` branch. Rename it to the convention with `git branch -m`
- Keep a branch current by rebasing onto `origin/main` and pushing with `--force-with-lease`; never merge `main` into a branch. `git log --first-parent main` then reads one commit per PR, and merged branches stay ancestors of `main`, so `git branch -d` and worktree removal see them as merged
- Commit subjects: `<type>: <what changed> (#<issue>)` with `feat`, `fix`, `test`, `refactor`, `docs` or `chore`
- Design docs live in `docs/plans/` and are committed. Implementation plans are working documents: never commit them

## Project Memory

`docs/project_notes/` holds what a session can't read off the code, so the next one doesn't relearn it:

- **decisions.md**: ADRs with context and trade-offs. Check it before proposing an architectural change; if a proposal conflicts with an ADR, say so and why the decision should change
- **key_facts.md**: configuration, internals and gotchas. Check it when debugging, and add what took effort to find out, including the lesson of a bug you fixed
- **The notes say what is true now.** When a change makes one wrong, fix it in the same PR: correct or delete the fact, mark a replaced ADR `superseded by ADR-NNN` in its heading, and delete a design doc in `docs/plans/` whose design is gone. Past work is in `git log --first-parent main` and the issues, not in the notes

When debugging, instrument with logging before attempting a fix, and confirm the fix is actually running.

<!-- dev-workflow:end -->

## Workflow Specifics

- **Gate:** `make check` (format check, clippy with warnings as errors, unit and end-to-end tests, on stable Rust). CI runs the same command on every PR and on every push to `main` (`.github/workflows/check.yml`)
- **Merge policy:** this project explains its scoring changes in PRs, so the merge commit has to carry that text. The repo is public, which lets GitHub's free plan enforce the ruleset. See the [merge policy](https://github.com/bhendo/claude-plugins/blob/main/plugins/dev-workflow/docs/merge-policy.md)
- **Public repo:** commit no secrets or private notes, and no scan report or finding about a private repository. Reports hold names and emails
- **Known-bad repositories:** clone them bare and read them through git and the analyzer only. Never check one out, build it, or open its files (`key_facts.md`, "Known-Bad Evaluation")
- **Worktrees:** `target/` is not shared, so the first build is a full one. The known-bad clones are in the main checkout: pass `--cache <main checkout>/target/known-bad` to `eval/known_bad.py run`, and do one run at a time, because it moves refs in those clones
- **Research:** check `docs/project_notes/research.md` (findings, academic sources, attack analysis) before designing a feature, and record new research there with its sources and relevance
- **AGENTS.md** is a symlink to this file. Edit this one

### When adding or changing a signal

- Follow the steps in `key_facts.md`, "Adding a new signal", including the known-bad comparison before and after
- Update `docs/anomaly_signals.md`: description, trigger conditions, weight, CLI flags, constants and ignored files. Move a new signal from "Planned" to "Implemented"
- Update the signal list and count in `README.md` and `docs/project_notes/key_facts.md`, and the status in the signal priority table in `docs/project_notes/research.md`
- Update `.claude/skills/git-analyzer/` (signal guide, report fields, and the known-bad detection figure in `SKILL.md`) so the agent skill matches the tool

### Style of the notes

- Bullet lists over tables, entries of one to three lines, each with its date, and URLs where there are any
