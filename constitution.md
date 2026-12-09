# ReconWizard Constitution

## Purpose
ReconWizard maps authorized web attack surfaces and reports evidence-backed vulnerability candidates. It must remain useful across supported platforms and safe by default.

## Non-negotiable rules
1. **Authorization:** Users must have explicit permission for every target. The tool must show this boundary in docs and generated playbooks.
2. **Safe defaults:** Default scans use bounded, non-destructive requests. Never run shell commands, destructive payloads, credential attacks, blind callbacks, or time-delay payloads automatically.
3. **Manual means manual:** SSRF, command injection, blind XSS, Log4Shell, race conditions, uploads, GraphQL introspection, and exploit tools stay classified/documented for operator-led testing. Do not auto-send these payloads.
4. **Evidence over claims:** Reflection and heuristic matches are candidates, not confirmed vulnerabilities. Preserve response evidence and explain uncertainty.
5. **Scope:** Every automated URL probe must validate scheme, hostname, and target scope. Direct URL mode must not broaden scope silently.
6. **Bounded work:** Cap request time, response bytes, URL counts, payload counts, and worker concurrency. Deep mode must remain predictable and visibly opt-in.
7. **No shell interpolation:** Use argument arrays and safe subprocess APIs. Never pass untrusted target data through a shell.
8. **Recoverability:** Persist configuration and stage progress before long-running work. An interrupted stage must be clearly marked incomplete and safe to rerun; never claim power-loss recovery without durable checkpoints.
9. **Data handling:** Do not print/store secrets unnecessarily. Keep target results local unless a user explicitly configures an external service.
10. **Payload provenance:** Record source and license for bundled payloads. Do not bundle material without a clear license. Optional external corpora must be opt-in and read-only.
11. **Compatibility:** Preserve existing CLI/menu behavior unless a requirement explicitly changes it. Add tests before changing shared behavior.
12. **Quality gate:** Run `python -m compileall -q main.py recon_wizard tests` and `python tests/test_core.py` before delivery. Document unavailable external-tool checks.
13. **Cross-platform:** Develop on Windows, but keep runtime and tests portable to Kali Linux. Use pathlib/stdlib, avoid hard-coded Windows paths and shell-specific behavior, and verify commands for both PowerShell and POSIX shells where relevant.
14. **Small, reviewable changes:** Prefer reuse, minimal diffs, explicit decisions, and documentation that matches actual behavior.

## Security decision boundary
When a probe could cause state changes, expose sensitive data, trigger external callbacks, consume significant resources, or execute code, keep it manual until a separate reviewed design authorizes a safe implementation.

## Change process
For each feature: state user value and safety boundary in `spec.md`; break work into verifiable tasks in `tasks.md`; implement in small steps; test each step; update the plan and docs when behavior changes.
