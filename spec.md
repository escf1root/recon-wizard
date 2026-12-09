# ReconWizard: Recon and Vulnerability Candidate Workflow

## 1. Summary
ReconWizard accepts a target, performs selected reconnaissance stages, and checks discovered URLs using bounded native probes. It also produces manual-testing targets and payload guidance without automatically executing high-risk tests.

## 2. Problem
Recon data alone leaves testers with large URL lists and inconsistent follow-up. A unified workflow should identify useful parameterized endpoints, apply safe checks, preserve findings, and make manual validation easier without silently turning recon into exploitation.

## 2.1 Development and runtime platforms
- Development happens on Windows.
- The repository is exported and run on Kali Linux.
- Python code, tests, paths, and user-facing commands must not depend on the development machine's absolute paths or shell.
- Keep platform-specific external tools optional and detect unavailable tools cleanly.

## 3. Goals
- Keep the current recon pipeline and step selection.
- Offer 14 vulnerability categories: 11 bounded native probes (`xss`, `html_injection`, `sqli`, `ssti`, `lfi`, `open_redirect`, `cors`, `crlf`, `oauth`, `deserialization`, `header_injection`) and 3 manual classifications (`ssrf`, `rce`, `graphql`).
- Support `all`, `deep`, explicit variants, `--test-url`, and optional `--param` filtering.
- Persist scan configuration and completed stage checkpoints so a user can resume after VM/terminal shutdown.
- Offer Ctrl+C actions to continue remaining steps, skip current stage, pause for resume, or quit.
- Filter static/CDN assets, dead hosts, tracking-only parameters, and duplicate parameter shapes before Nuclei or probes run.
- Label merged findings as `[VERIFY]` or `[INFO]` so review effort follows signal strength.
- Rotate curated loxs payloads during explicit deep mode; optionally read Penetration-List material from a user-provided local clone.
- Save candidates, merged findings, manual target groups, and a playbook.
- Make source, license, authorization, limits, and uncertainty visible.

## 4. Non-goals
- Confirming exploitability from reflection or fingerprints alone.
- Automatic SSRF, command execution, blind XSS, Log4Shell, race, upload, smuggling, or GraphQL introspection requests.
- Automatic dalfox/sqlmap/commix/smuggler execution.
- POST/JSON/body parameter mutation in current native probes. Safe header canaries are limited to bounded reflection checks.
- Collecting or exfiltrating credentials, files, or private data.

## 5. User stories
1. As an authorized tester, I can enter a domain and choose recon steps and vulnerability variants.
2. As a tester with a suspected parameter, I can test its URL directly and restrict injection to one query parameter.
3. As a tester seeking broader coverage, I can opt into deep payload variants and know that request counts increase.
4. As a reviewer, I can distinguish automated candidates from manual-only target classes and verify evidence.
5. As a maintainer, I can trace payload provenance and avoid redistributing unlicensed lists.

## 6. Functional requirements
- `--steps` supports the documented stages 1–7; stage 6 runs Nuclei, stage 7 creates vulnerability outputs.
- `--vuln` accepts category names, numeric menu positions, `all`, and `deep`. `--deep` can be combined with selected categories.
- `--test-url` accepts one or more comma-separated URLs, skips recon, and writes `vuln_candidates.txt` and `findings.txt`.
- `--param NAME` limits injection to those query keys (comma-separated). Current support is query strings plus safe request headers.
- `--probe-rate N` caps total native probe traffic; `--exclude REGEX` drops matching URLs before scanning.
- Target pre-filtering removes static assets, `.js` bundles, CDN challenge paths, dead hosts, tracking-only parameters, and duplicate parameter shapes.
- Automated probes stay in target scope; use bounded timeout and body size.
- Header checks send only canary values and inspect reflection/redirect metadata; they never send destructive or body payloads.
- `vuln_targets.txt` groups manual candidates by IDOR, LFI, SSRF, command injection, GraphQL, race, upload, and serialized-data markers.
- `findings.txt` labels Nuclei and native probe sources and marks each candidate `[VERIFY]` or `[INFO]`.
- `oneliners.txt` and `payloads/manual/MANUAL.md` provide operator-led commands and payload references.
- Built-in loxs corpus attribution remains with bundled payload files. Penetration-List files remain external until a license is confirmed.

## 7. Safety requirements
- Authorization warning in user-facing docs and generated commands.
- No automatic use of external callback hosts or execution-oriented payload classes.
- No time-based/heavy SQLi payloads in native probes.
- Clearly state that full external corpora can increase traffic; external loading stays opt-in.
- Avoid treating an HTTP error, reflection, or endpoint classification as proof of vulnerability.

## 8. Output contract
- `nuclei_targets.txt`: filtered live/application targets actually passed to Nuclei and native probes.
- `vuln_candidates.txt`: `[category] URL | evidence` lines from safe probes.
- `findings.txt`: source-prefixed Nuclei/probe candidates with `[VERIFY]`/`[INFO]` confidence labels.
- `vuln_targets.txt`: manual-only URL groups.
- `vuln_urls.txt`: parameterized in-scope URL list for playbook commands.
- `oneliners.txt`: commands for manual use; never executed by ReconWizard.
- `secret.txt`: static secret matches with localized context lines; unverified.
- `secret.txt.progress.json`: completed JS URLs for resume.

## 9. Acceptance criteria
- Existing core tests pass, plus coverage for all category parsing, URL injection, classification, local HTTP probe behavior, optional corpus loading, and direct mode.
- A local HTTP server smoke test confirms direct mode writes expected files without network access outside localhost.
- CLI help and README/PRD agree with implementation.
- External corpora are not bundled without an explicit compatible license.
- Every manual-only class is labeled as unverified and never automatically probed.

## 10. Open constraints
- Native probes target query parameters and bounded canary request headers; they do not send request bodies.
- Penetration-List repository currently exposes no declared license; keep loader opt-in and ask users to review terms.
- External scanner integrations depend on installed tool versions and require separate end-to-end validation.
- Kali Linux export needs a clean checkout/package and documented Linux dependency setup; do not copy Windows virtual environments or generated output.
