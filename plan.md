# Implementation Plan

## Current baseline
ReconWizard already has a Python recon pipeline, stages 1–7, CLI/menu category selection, safe native probes, direct URL testing, Nuclei integration, and output aggregation. Existing changes must be preserved.
Development remains on Windows; every shipped change must run from a clean checkout on Kali Linux.

## Build sequence
### Phase 0 — Baseline and safety review
- Record current tests and CLI behavior.
- Audit the existing code paths before changing them.
- Keep user changes intact; confirm target scope and output contracts.

### Phase 1 — Payload source integration
- Retain curated loxs files with BSD-3 attribution.
- Keep Penetration-List files out of the repository until its license is clear.
- Add opt-in local loader and deterministic sample selection.
- Remove unsafe or irrelevant material from any automated path.

### Phase 2 — Coverage and classification
- Add HTML injection probe and manual SSRF/RCE/GraphQL categories.
- Add LFI/SSRF/RCE parameter hints and GraphQL endpoint classification.
- Ensure manual classifications do not send test requests.
- Keep deep mode explicit and cap payload samples.

### Phase 3 — Manual workflow
- Add a manual payload guide with placeholders and verification notes.
- Label commands as examples requiring authorization and operator review.
- Do not launch those commands from the application.

### Phase 4 — Specs and verification
- Align Constitution, spec, plan, tasks, README, and PRD.
- Run compilation and test suite.
- Run direct-mode smoke against local HTTP server.
- Review diff for accidental changes and unsupported behavior claims.
- Verify portable paths and run documented commands in Windows PowerShell and Kali-compatible POSIX shell.

## Data flow
Target input → validation/scope → selected recon stages → URL inventory → safe native probes + Nuclei (when selected) → `findings.txt`; URLs also map to `vuln_targets.txt` and manual playbook outputs.

## Risk controls
- Low-confidence heuristic results remain candidates.
- Limit concurrency and payload count; use existing timeout/body caps.
- Do not execute third-party commands or network calls during tests.
- Do not bundle unlicensed upstream files.

## Deferred
- POST/JSON/body injection needs explicit design and tests. Safe header canaries are implemented; body mutation is not.
- SSRF safe canary workflows need authorization UX and callback ownership validation.
- Authenticated scans need secure credential storage and explicit scope.
- Machine-readable JSON report needs stable schema request.
