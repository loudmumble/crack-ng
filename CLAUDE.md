# CLAUDE.md -- crack-ng Agent Context

## Verification Protocol
When I say 'verify' or 'run a loop', systematically: 1) Build the project first, 2) Test each feature end-to-end, 3) Only claim 'done' after actual verification with evidence. NEVER claim something works without running it.

## Environment
- Primary language: Rust. Ensure `cargo` and `rustc` are on PATH before starting work.
- Always check for existing tokens/credentials in environment variables before asking the user.
- Build ALL targets in Makefile, not a subset.

## Communication Rules
- Do NOT speculate about causes (VPN, routing, etc.) — investigate actual code first.
- Do NOT add licenses, co-author attributions, or other metadata without explicit permission.
- When asked to make a simple change, make the change immediately. Do not explore the codebase first.

## Project Overview

Rust CLI tool that orchestrates Hashcat and John the Ripper for automated hash cracking. Single binary, multi-module (~4300 lines), ratatui TUI. Identifies 62 hash types, auto-tunes GPU parameters.

## Key Files

- `src/main.rs` -- Entry point, arg merging, --identify mode, binary file detection (~810 lines).
- `src/state.rs` -- Args struct, 62-type hash signature table, job/state structs.
- `src/engine.rs` -- GPU detection, optimized params, Hashcat/JtR orchestration (~980 lines).
- `Cargo.toml` -- Dependencies: clap, ratatui, crossterm, tokio, serde, csv, anyhow, tempfile, chrono, home, regex, lazy_static.

## Build

```bash
cargo build --release
cargo check   # Fast type-check without codegen
```

## Architecture

- **SIGNATURES** (lazy_static vec, 62 entries) -- Priority-ordered regex table for hash identification. Order is critical: specific patterns before generic hex patterns. `iter().find()` returns first match. Supports positional args (`crack-ng hashes.txt wordlist.txt`).
- **run_orchestrator()** -- Async job runner. Iterates job queue, spawns Hashcat/JtR processes, streams output via tokio async readers. Uses tab separator for hashcat output to handle colon-containing hash formats.
- **TUI** -- ratatui + crossterm. Five tabs: Dashboard, Jobs, Recovered, Report, Strategy. 150ms poll loop.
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
