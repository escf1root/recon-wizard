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
- [x] Verify CLI help lists all 13 categories and `--deep`.
- [ ] Review for absolute Windows paths, shell-specific assumptions, and Windows-only dependencies.
- [ ] Verify clean-checkout install/test/run commands for Kali Linux; do not copy `.venv`, caches, or result files.
- [ ] Inspect `git diff` and `git status`; preserve unrelated/untracked user files.
- [ ] Record verified outcome and remaining license/manual-test limits.
