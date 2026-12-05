# crack-ng Architecture

crack-ng is an intelligent hash-cracking orchestrator that provides a unified interface for Hashcat and John the Ripper.

## Design Goals

1. **Hardware Agnostic**: Automatically detect GPU/CPU availability and choose the best engine.
2. **Format Intelligent**: Automated identification of 62+ hash types without manual user selection.
3. **Adaptive Attack**: Use recovered passwords to generate new candidate masks in real-time (Cascade mode).
4. **Resilient**: Atomic session management allows resuming complex multi-stage jobs.

## Core Modules

### 1. Engine Orchestrator (`engine.rs`)
- **Process Management**: Asynchronous execution of sub-processes with real-time status parsing (Hashcat `--status-json` and JtR `--progress-every=5`), per-stage runtime caps (`--stage-timeout`), and native engine checkpointing (`--session` / `--restore`).
- **Hardware Tuning**: Detects VRAM and GPU devices across NVIDIA (`nvidia-smi`), AMD ROCm/HIP, OpenCL, and Apple Metal (`hashcat -I`) to set optimal workload profiles (`-w`, `-O`).
- **Engine Selection**: Prioritizes Hashcat for GPU-supported hashes and JtR for complex/CPU-only formats (including `--mask=` support in cascade mode).

### 2. Detection & State (`state.rs`)
- **Signature Engine**: Uses regex-based patterns to identify 63 distinct hash formats, with `-m` override for ambiguous generic hex and unknown hashes.
- **Job Queue & Account Correlation**: Breaks down multi-hash files into optimized jobs grouped by algorithm and retains `hash -> accounts` mappings from structured formats for reporting and export.

### 3. Cascade Attack (`cascade.rs` & `mask.rs`)
- **Stage Progression**: Orchestrates the multi-stage attack from potfile lookup to incremental brute-force.
- **Adaptive Feedback**: Extracts cracked base words + account/domain tokens to inject targeted wordlist+rules stages alongside dynamic character-class masks.

### 4. Terminal Interface (`tui.rs`)
- Built with **ratatui**.
- Provides real-time dashboard, job management, and recovered credential browsing.

### 5. Export & Reporting (`export.rs` & `report.rs`)
- **Structured Data**: CSV/JSON export for tool integration.
- **Auditing**: Generates styled HTML reports with password policy compliance metrics.

## Data Flow

1. **Ingest**: CLI receives hash file or raw string.
2. **Identification**: `state.rs` identifies hash types and builds a job queue.
3. **Execution**: `engine.rs` starts the appropriate cracking engine.
4. **Monitoring**: TUI displays live progress by parsing engine status outputs.
5. **Recovery**: Recovered passwords are saved to the potfile and the internal session database.
6. **Adaptive Loop**: (In Cascade mode) Cracked passwords trigger new mask generation in `mask.rs`.
7. **Finalization**: User exports results or generates a report.
