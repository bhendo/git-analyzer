# Issues/Work Log Template

This file demonstrates the format for logging work completed on tickets. Keep it simple - just enough to remember what was done. Full details live in Jira/GitHub.

## Format

Each entry should include:

- Date (YYYY-MM-DD)
- Ticket ID
- Brief description (1-2 lines)
- URL to ticket (if available)
- Status (optional: completed, in-progress, blocked)

Use bullet lists for simplicity. This is NOT a replacement for your ticket system - it's a quick reference log.

## Entries

### 2026-01-23 - MVP-001: Define CLI interface and JSON report schema

- **Status**: Completed
- **Description**: Defined CLI flags, report schema, and example JSON output for the MVP
- **URL**: <https://github.com/bhendo/git-analyzer-codex/issues/1>
- **Notes**: Documented scan command and streaming assumptions

### 2026-01-23 - MVP-002: Implement git log streaming parser

- **Status**: Completed
- **Description**: Parse metadata, numstat, and paths from a single streaming git log command
- **URL**: <https://github.com/bhendo/git-analyzer-codex/issues/2>
- **Notes**: Added streaming parser with binary markers, wired scan to count commits

### 2026-01-23 - MVP-003: Baseline statistics (online)

- **Status**: Completed
- **Description**: Added Welford stats for size metrics and per-actor time-of-day histograms
- **URL**: <https://github.com/bhendo/git-analyzer-codex/issues/3>
- **Notes**: Baselines computed per author during scan; memory bounded by actor count

### 2026-01-23 - MVP-004: Anomaly scoring and top-N ranking

- **Status**: Completed
- **Description**: Score commits against baselines, capture explainable signals, and keep top suspicious results
- **URL**: <https://github.com/bhendo/git-analyzer-codex/issues/4>
- **Notes**: Store explainable signal reasons for each commit

### 2026-01-23 - MVP-005: JSON output pipeline

- **Status**: Completed
- **Description**: Emit JSON report with metadata, suspicious commits, scoring details, and alias-normalized identities
- **URL**: <https://github.com/bhendo/git-analyzer-codex/issues/5>
- **Notes**: Alias file parsing and normalization wired into scan/output

## Tips

- Keep descriptions brief (1-2 lines max)
- Always include ticket URL for easy reference
- Update status if work gets blocked or resumed
- Optional: Group by week or sprint for better organization
- Don't duplicate ticket details - link to source of truth
- Clean out very old entries periodically (3+ months)
- Include both Jira and GitHub tickets as appropriate
