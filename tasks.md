# Implementation Tasks

Status: `[x]` complete, `[ ]` pending. Keep tasks small and update this file as work changes.

## 0. Baseline
- [x] Inspect existing recon and vulnerability pipeline before editing.
- [x] Run compile check and current core tests.
- [x] Record existing scope, outputs, and CLI behavior.
- [x] Record platform requirement: develop on Windows, export/run on Kali Linux.

## 1. External corpus handling
- [x] Clone Penetration-List to approved temporary storage for review.
- [x] Inspect relevant XSS, redirect, LFI, SQLi, SSRF, command-injection, GraphQL, and Log4Shell lists.
- [x] Verify license metadata; repository API reports no declared license.
- [x] Keep Penetration-List payloads out of committed files.
- [x] Add optional read-only runtime loader using `RECONWIZARD_PENLIST_DIR`.
- [ ] Confirm upstream license/terms before recommending redistribution or routine use.

## 2. Scanner coverage
- [x] Add HTML injection native probe.
- [x] Add manual SSRF, RCE, GraphQL categories and URL classifiers.
- [x] Extend LFI/SSRF/RCE parameter-name classification.
- [x] Extend deep mode with bounded Penetration-List XSS/redirect/LFI samples.
- [ ] Review redirect payload canonicalization and classification against additional URL fixtures.
- [ ] Confirm direct test mode rejects malformed, unsupported-scheme, and out-of-scope URLs.

## 3. Manual payload workflow
- [x] Add manual payload references for SSRF, command injection, Log4Shell, HTML injection, blind XSS, GraphQL, and parameter candidates.
- [x] Label manual tests as operator-run and authorized-only.
- [ ] Replace any environment-specific/unsafe example values with universally valid documentation placeholders.
- [ ] Add per-category manual validation checklist and evidence fields.

## 4. Specification
- [x] Add `constitution.md`.
- [x] Add `spec.md`.
- [x] Add `plan.md`.
- [x] Add `tasks.md`.
- [x] Update README and PRD for current categories and corpus behavior.
- [ ] Review the four documents together for terminology and scope consistency.

## 5. Verification and closeout
- [ ] Run `python -m compileall -q main.py recon_wizard tests`.
- [ ] Run `python tests/test_core.py` and verify every test actually executes.
- [ ] Run local-server direct-mode smoke for XSS/HTML and output files.
- [x] Verify CLI help lists all 14 categories and `--deep`.
- [ ] Review for absolute Windows paths, shell-specific assumptions, and Windows-only dependencies.
- [ ] Verify clean-checkout install/test/run commands for Kali Linux; do not copy `.venv`, caches, or result files.

## 6. Durable resume and interruption handling
- [x] Persist scan configuration and active/completed stage state atomically.
- [x] Add `--resume-from DIR` to restore saved target, selections, profile, and options.
- [x] Add `--continue-last` to find the latest scan state below the current directory.
- [x] Add Ctrl+C choices to external command and vulnerability stages.
- [x] Checkpoint vulnerability findings as URLs complete.
- [x] Save scan options atomically and clear downstream completion flags after an interrupted stage.
- [ ] Add process-level integration tests for Ctrl+C, child cleanup, and resume from a copied result directory.
- [ ] Validate kill/VM reboot recovery on Kali with real external tools installed.
- [ ] Inspect `git diff` and `git status`; preserve unrelated/untracked user files.
- [ ] Record verified outcome and remaining license/manual-test limits.

## 7. False-positive and signal-quality upgrades
- [x] Filter static/CDN/JS URLs, tracking-only parameters, and duplicate parameter shapes before Nuclei/probes.
- [x] Build `nuclei_targets.txt` from live hosts plus in-scope application/JS endpoints; keep dead hosts out.
- [x] Probe every meaningful query parameter, including valueless keys, with per-category priority ordering.
- [x] Add bounded safe header probes (`X-Forwarded-Host`, `Forwarded`, `X-Host`, deep `Host`) with redirect/attribute evidence.
- [x] Require executable XSS reflection context and inspect every raw occurrence.
- [x] Require canary reflection plus credentials for CORS findings; expand deep origin variants.
- [x] Classify JS fetch failures by HTTP status/timeout/SSL and add context lines to `secret.txt`.
- [x] Label `findings.txt` entries `[VERIFY]`/`[INFO]` and sort high-signal candidates first.
- [x] Checkpoint processed JS URLs in `secret.txt.progress.json` for resume.
- [x] Add `--probe-rate` and `--exclude` controls, and check only tools required by selected steps.
- [ ] End-to-end Kali run with real subfinder/httpx/katana/nuclei (operator-led, deferred).
- [ ] Validate header-canary findings against a cache/proxy fixture to confirm accept/deny rules.
