# Architectural Decisions Template

This file demonstrates the format for logging architectural decisions (ADRs). Use bullet lists for clarity.

## Format

Each decision should include:

- Date and ADR number
- Context (why the decision was needed)
- Decision (what was chosen)
- Alternatives considered
- Consequences (trade-offs, implications)

## Tips

- Number decisions sequentially (ADR-001, ADR-002, etc.)
- Always include date for context
- Be honest about trade-offs (use ✅ and ❌)
- Keep alternatives brief but clear
- Update decisions if they're revisited/changed
- Focus on "why" not "how" (implementation details go elsewhere)

## Entries

### ADR-001: Rust CLI with Streaming, In-Memory Analysis (2026-01-23)

**Context:**

- Need a portable command line tool for security analysis across very large git histories
- Repositories may have millions of commits, so per-commit storage is not feasible
- Output should be JSON-first for automation and downstream analysis

**Decision:**

- Build a Rust CLI that performs streaming analysis without persistent storage
- Use a two-pass scan to compute baselines then score anomalies while keeping memory bounded
- Emit JSON reports (text output deferred)

**Alternatives Considered:**

- Persistent database (Postgres/SQLite) -> Rejected: portability and operational overhead
- Single-pass with approximate baselines -> Rejected: accuracy trade-offs for anomaly scoring
- Non-Rust runtime (Python/Node) -> Rejected: performance and memory efficiency concerns at scale

**Consequences:**

- ✅ Portable, fast CLI with low runtime dependencies
- ✅ Handles very large repos with bounded memory
- ✅ JSON output integrates with other tools easily
- ❌ Two-pass scan increases runtime for large histories
- ❌ Text output requires additional implementation later
