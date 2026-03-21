# CLAUDE.md -- crack-ng Agent Context

## Project Overview

Rust CLI tool that orchestrates Hashcat and John the Ripper for automated hash cracking. Single binary, single source file, ratatui TUI.

## Key Files

- `src/main.rs` -- All application code (~760 lines). Hash signatures, TUI, orchestrator, session management, DB viewer, export.
- `Cargo.toml` -- Dependencies: clap, ratatui, crossterm, tokio, serde, csv, anyhow, tempfile, chrono, home, regex, lazy_static.

## Build

```bash
cargo build --release
cargo check   # Fast type-check without codegen
```

## Architecture

- **SIGNATURES** (lazy_static vec) -- Priority-ordered regex table for hash identification. Order is critical: specific patterns before generic hex patterns. `iter().find()` returns first match.
- **run_orchestrator()** -- Async job runner. Iterates job queue, spawns Hashcat/JtR processes, streams output via tokio async readers.
- **TUI** -- ratatui + crossterm. Three tabs: Dashboard, Job Queue, Recovered. 150ms poll loop.
- **Sessions** -- Saved to `~/.crack-ng/sessions/<name>/`. Hash files are copied into session dir so they survive /tmp cleanup. JSON serialization via serde. Legacy flat `.json` format still readable.
- **DB Viewer** -- Launched without `-H` flag. Aggregates recovered hashes across all sessions.

## Session Persistence

Sessions are stored as directories under `~/.crack-ng/sessions/`:
- `session.json` -- Serialized CrackState (jobs + recovered hashes)
- `job_N.hashes` -- Copied hash files (not symlinked from /tmp)

## Hard Rules

- No `as any` or type escape hatches
- No new dependencies without explicit approval
- GitLab only: `ssh://git@gitlab.loudmumble.com:2424/loudmumble/crack-ng.git`
- No GitHub references anywhere
- Do not rewrite main.rs wholesale -- make targeted edits
- Do not change TUI layout or keybindings without approval
- Do not modify orchestrator logic unless fixing a specific bug
- No emojis in code or documentation
