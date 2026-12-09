"""
ReconWizard - Automated reconnaissance toolkit
Copyright (C) 2025 Escape

This program is free software: you can redistribute it and/or modify
it under the terms of the MIT License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
MIT License for more details.

You should have received a copy of the MIT License
along with this program. If not, see <https://opensource.org/licenses/MIT >.
"""
import os
import subprocess
import shutil
import sys
import threading
import signal
from urllib.parse import urlsplit
from colorama import Fore, Style

from recon_wizard.checks import find_httpx
from recon_wizard.classifier import classify_file, filter_app_urls, priority_hosts
from recon_wizard.osint_subs import collect
from recon_wizard.state import State
from recon_wizard.js_analyzer import analyze
from recon_wizard.vuln_checks import (
    PROBES, classify_targets, configure_rate, header_probe_targets, run_checks,
    urls_with_params, write_findings, write_playbook, write_targets,
)


def get_httpx_path():
    return find_httpx() or 'httpx'


def _nonempty(path):
    return os.path.exists(path) and os.path.getsize(path) > 0


def _interrupt_choice():
    """Choose the current-stage and scan behavior after Ctrl+C."""
    while True:
        try:
            choice = input("Interrupted: [c]ontinue scan, [s]kip stage, [p]ause/resume later, [q]uit? ").strip().lower()
        except EOFError:
            return "pause"
        if choice in ("c", "continue"):
            return "continue"
        if choice in ("s", "skip"):
            return "skip"
        if choice in ("p", "pause", "resume"):
            return "pause"
        if choice in ("q", "quit"):
            return "quit"
        print("Choose c, s, p, or q.")


def run_command(args, step_name, output_file=None, stdin_file=None, tee_file=None, check_output=False,
                interrupt_handler=None):
    """Run args (list, never a shell). Return True on success.

    stdin_file: feed file to stdin. tee_file: write stdout to file while printing.
    Return False on tool error, 'interrupted' or 'skip' when Ctrl+C continues.
    """
    print(f"\n{Fore.CYAN} {Style.BRIGHT}{step_name}")
    print(Fore.CYAN + "─" * 70)

    stdin = out = process = None
    try:
        stdin = open(stdin_file, encoding="utf-8", errors="replace") if stdin_file else None
        out = open(tee_file, "w", encoding="utf-8") if tee_file else None
        process = subprocess.Popen(
            args,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL if tee_file else subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=(os.name != "nt"),
        )
        try:
            for line in process.stdout:
                print(Fore.WHITE + line.rstrip())
                if out:
                    out.write(line)
            process.wait()
        except KeyboardInterrupt:
            raise
    except KeyboardInterrupt:
        print("\n\n" + Fore.YELLOW + " Process interrupted by user (Ctrl+C)")
        if process:
            if os.name != "nt":
                try:
                    os.killpg(process.pid, signal.SIGINT)
                except OSError:
                    process.terminate()
            else:
                process.terminate()
            choice = None
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        choice = interrupt_handler() if interrupt_handler else _interrupt_choice()
        if choice == "quit":
            return "quit"
        if choice in ("continue", "skip"):
            print(Fore.YELLOW + "  Skipping interrupted command; continuing with remaining steps.")
            return "skip"
        print(Fore.YELLOW + "  Stopped safely. Re-run with --resume to continue later.")
        return "pause"
    except (OSError, ValueError) as e:
        print(Fore.RED + f"ERROR: {e}")
        return False
    finally:
        for f in (stdin, out):
            if f:
                f.close()

    ok = process.returncode == 0
    if not ok:
        print(Fore.RED + f"Exit code {process.returncode}")

    target = output_file or tee_file
    if target:
        name = os.path.basename(target)
        if not os.path.exists(target):
            print(Fore.RED + f"Output file not created - {name}")
            return False
        size = os.path.getsize(target)
        if size == 0:
            color = Fore.RED if check_output else Fore.YELLOW
            print(color + f" Output empty - {name}")
            return False if check_output else ok
        print(Fore.GREEN + f"{name} ({size} bytes)")
    return ok


class ScanInterrupted(Exception):
    """Raised when operator chooses to stop and resume a scan later."""


def _run_stage_command(state, stage_name, args, step_name, **kwargs):
    state.start(stage_name)
    result = run_command(args, step_name, interrupt_handler=_interrupt_choice, **kwargs)
    if result == "quit":
        raise SystemExit(0)
    if result == "pause":
        raise ScanInterrupted(stage_name)
    if result == "skip":
        state.done(stage_name)
        return True
    if result is True:
        state.done(stage_name)
    elif result is False:
        state.data.pop("running", None)
        state._save()
    return result


STEP_OF = {"subdomains": 1, "httpx": 2, "wayback": 3, "katana": 3, "uro": 4,
           "classify": 5, "js": 5, "nuclei": 6, "vuln": 7}
KATANA_EXCLUDE = "woff,woff2,ttf,eot,css,png,jpg,jpeg,gif,svg,ico"


def _merge_lines(dest, *sources):
    """Write sorted unique lines of dest + sources back to dest. Return count."""
    lines = set()
    for path in (dest,) + sources:
        if isinstance(path, (set, list)):
            lines |= set(path)
        elif os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                lines |= {l.strip() for l in f if l.strip()}
    with open(dest, "w", encoding="utf-8") as f:
        f.write("".join(l + "\n" for l in sorted(lines)))
    return len(lines)


# subfinder args, katana depth (None = no katana), max JS files (None = all)
PROFILES = {
    "fast": ([], None, 200),
    "balanced": (["-all"], 2, None),
    "deep": (["-all", "-recursive"], 3, None),
}


def run_recon(target, output_dir, secretfinder_script, nuclei_templates, concurrency=20,
              with_nuclei=False, osint=True, use_katana=True, profile="balanced", resume=False,
              steps=None, vuln_categories=None, vuln_deep=False, probe_rate=None, url_exclude=None):
    if steps is None:
        # Safe default: recon + native probes; Nuclei must be requested explicitly.
        steps = {1, 2, 3, 4, 5, 7}
    print("\n" + Fore.GREEN + Style.BRIGHT + "=" * 70)
    print(Fore.GREEN + Style.BRIGHT + "    Starting Reconnaissance")
    print(Fore.GREEN + Style.BRIGHT + "=" * 70)

    configure_rate(probe_rate)
    if probe_rate:
        print(Fore.CYAN + f" Probe rate limit: {probe_rate} requests/second")
    httpx_cmd = get_httpx_path()
    print(Fore.CYAN + f" Using httpx: {httpx_cmd}\n")

    p = lambda name: os.path.join(output_dir, name)
    subdomain_file, aktif_sub_file = p("subdomain.txt"), p("aktif_sub.txt")
    urls_file, filter_urls_file = p("urls.txt"), p("filter_urls.txt")
    info_file, js_file = p("info.txt"), p("js.txt")
    secret_file, endpoints_file = p("secret.txt"), p("js_endpoints.txt")
    targets_file = p("nuclei_targets.txt")

    sub_args, katana_depth, js_limit = PROFILES[profile]
    state = State(p("state.json"), resume)
    print(Fore.CYAN + f" Profile: {profile}" + (" (resume)" if resume else ""))
    if resume and state.data.get("running"):
        print(Fore.YELLOW + f" Previous run stopped during '{state.data['running']}'; that stage will rerun or continue from its checkpoint.")
        state.reopen_incomplete({name for name, number in STEP_OF.items() if number in steps})
    if not resume or not state.get_config():
        state.save_config({
        "target": target, "profile": profile, "steps": sorted(steps),
        "vuln_categories": sorted(vuln_categories or []), "vuln_deep": bool(vuln_deep),
        "with_nuclei": bool(with_nuclei), "osint": bool(osint), "use_katana": bool(use_katana),
        "concurrency": int(concurrency), "nuclei_templates": nuclei_templates,
        "secretfinder_script": secretfinder_script,
        "probe_rate": probe_rate, "url_exclude": url_exclude,
        })

    def stage(name):
        """True if stage must run. Prints notice when unselected or resumed."""
        if STEP_OF[name] not in steps:
            print(Fore.YELLOW + f" Not selected: '{name}'")
            return False
        if state.skip(name):
            print(Fore.YELLOW + f" Resume: '{name}' already done")
            return False
        return True

    def finish_empty(name):
        state.finish_empty(name)

    if stage("subdomains"):
        osint_out = {}
        osint_thread = None
        if osint:
            osint_thread = threading.Thread(
                target=lambda: osint_out.update(zip(("subs", "report"), collect(target))), daemon=True)
            osint_thread.start()
        sub_result = _run_stage_command(state, "subdomains", ["subfinder", "-d", target] + sub_args + ["-o", subdomain_file],
                                        "Step 1/7 Subfinder - Enumerating subdomains", output_file=subdomain_file,
                                        check_output=True)
        if osint_thread:
            osint_thread.join()
            print(Fore.CYAN + f" OSINT passive sources: {osint_out.get('report')}")
        total = _merge_lines(subdomain_file, osint_out.get("subs", set()))
        if total:
            n_pri = priority_hosts(subdomain_file, p("priority_hosts.txt"), target)
            print(Fore.GREEN + f"{total} unique subdomains, {n_pri} priority -> priority_hosts.txt")
        if sub_result is True:
            state.done("subdomains")

    if stage("httpx"):
        if _nonempty(subdomain_file):
            result = _run_stage_command(state, "httpx", [httpx_cmd, "-l", subdomain_file, "-fc", "403,404", "-o", aktif_sub_file],
                                        "Step 2/7 Httpx - Filtering active subdomains", output_file=aktif_sub_file,
                                        check_output=True)
            if result is True:
                state.done("httpx")
        else:
            print(Fore.YELLOW + " Skipping Httpx - no subdomains found.")
            finish_empty("httpx")

    if stage("wayback"):
        if _nonempty(aktif_sub_file):
            result = _run_stage_command(state, "wayback", ["waybackurls"], "Step 3/7 Waybackurls - Fetching archived URLs",
                                        stdin_file=aktif_sub_file, tee_file=urls_file, check_output=True)
            if result is True:
                state.done("wayback")
        else:
            print(Fore.YELLOW + " Skipping Waybackurls - no active subdomains.")
            finish_empty("wayback")

    if use_katana and katana_depth and stage("katana"):
        if _nonempty(aktif_sub_file) and shutil.which("katana"):
            katana_file = p("katana_urls.txt")
            if _run_stage_command(state, "katana", ["katana", "-list", aktif_sub_file, "-silent", "-nc", "-jc", "-d", str(katana_depth),
                            "-ef", KATANA_EXCLUDE, "-o", katana_file],
                           "Step 3/7 Katana - Crawling active hosts", output_file=katana_file):
                _merge_lines(urls_file, katana_file)
                state.done("katana")
        else:
            print(Fore.YELLOW + " Skipping Katana - not installed or no active hosts.")
            if 3 in steps:
                finish_empty("katana")

    if stage("uro"):
        if _nonempty(urls_file):
            result = _run_stage_command(state, "uro", ["uro"], "Step 4/7 Uro - Cleaning duplicate URLs",
                                        stdin_file=urls_file, tee_file=filter_urls_file, check_output=True)
            if result is True:
                state.done("uro")
        else:
            print(Fore.YELLOW + " Skipping Uro - no URLs found.")
            finish_empty("uro")

    if stage("classify"):
        state.start("classify")
        print(f"\n{Fore.CYAN} Step 5/7 Classify - Sensitive files + JavaScript files")
        print(Fore.CYAN + "─" * 70)
        if _nonempty(filter_urls_file):
            n_info, n_js = classify_file(filter_urls_file, info_file, js_file)
            print(Fore.GREEN + f"{n_info} sensitive URLs -> info.txt, {n_js} JS URLs -> js.txt")
            state.done("classify")
        else:
            print(Fore.YELLOW + " Skipping classification - no filtered URLs.")
            finish_empty("classify")

    if stage("js"):
        print(f"\n{Fore.MAGENTA} Step 5/7 JS Analysis - Secrets + endpoints ({concurrency} workers)")
        print(Fore.MAGENTA + "─" * 70)
        if _nonempty(js_file):
            state.start("js")
            try:
                with open(js_file, encoding="utf-8", errors="replace") as f:
                    js_urls = list(dict.fromkeys(l.strip() for l in f if l.strip()))
                if js_limit:
                    js_urls = js_urls[:js_limit]
                print(Fore.CYAN + f"{len(js_urls)} JavaScript files. Ctrl+C offers continue, skip, pause, or quit.\n")
                res = analyze(
                    js_urls, secret_file, endpoints_file, concurrency, secretfinder_script,
                    on_progress=lambda i, n, u: print(Fore.CYAN + f"   [{i}/{n}] {u}"),
                    resume=resume,
                )
                print(f"\n{Fore.GREEN}{res['unique']} unique, {res['duplicates']} duplicate, "
                      f"{res['skipped_non_js']} non-JS skipped, "
                      f"{res['errors']} failed, {res['endpoints']} endpoints")
                if res.get("error_details"):
                    print(Fore.YELLOW + "   Fetch errors (inconclusive): " + ", ".join(
                        f"{name}={count}" for name, count in sorted(res["error_details"].items())))
                for name, n in sorted(res["secret_counts"].items()):
                    print(Fore.MAGENTA + f"   {name}: {n}")
                if res["secret_counts"]:
                    print(Fore.YELLOW + "   Static secret matches are unverified; check secret.txt before treating them as exposed credentials.")
                state.done("js")
            except KeyboardInterrupt:
                choice = _interrupt_choice()
                if choice == "quit":
                    raise SystemExit(0)
                if choice == "pause":
                    raise ScanInterrupted("js")
                print(Fore.YELLOW + "JS stage skipped after interrupt; later stages will continue.")
                state.done("js")
        else:
            print(Fore.YELLOW + " No JavaScript files found, skipping.")
            finish_empty("js")

    n_targets = 0
    if 6 in steps or 7 in steps:
        print(f"\n{Fore.CYAN} Target filtering - dropping static/CDN assets, dead hosts, duplicate shapes")
        print(Fore.CYAN + "─" * 70)
        live_hosts = None
        if _nonempty(aktif_sub_file):
            with open(aktif_sub_file, encoding="utf-8", errors="replace") as f:
                live_hosts = {(urlsplit(line.strip()).hostname or "").lower().rstrip(".")
                              for line in f if line.strip()}
            live_hosts.discard("")
        n_targets = filter_app_urls(filter_urls_file, targets_file, target,
                                    extra_files=[endpoints_file, aktif_sub_file],
                                    exclude=url_exclude, live_hosts=live_hosts)
        print(Fore.GREEN + f"{n_targets} probe/Nuclei targets -> nuclei_targets.txt")
        if not n_targets:
            print(Fore.YELLOW + " No usable targets after filtering - is the target reachable?")

    print(f"\n{Fore.RED} Step 6/7 Nuclei - Vulnerability scanning")
    print(Fore.RED + "─" * 70)
    nuclei_output = None
    if 6 in steps:
        if stage("nuclei"):
            if n_targets:
                if nuclei_templates:
                    nuclei_output = p("nuclei_custom_scan.txt")
                    cmd = ["nuclei", "-l", targets_file, "-t", nuclei_templates, "-ept", "ssl", "-o", nuclei_output]
                else:
                    nuclei_output = p("nuclei.txt")
                    print(Fore.CYAN + " Default Nuclei profile: medium/high/critical, selected intrusive tags excluded, 5 req/s.")
                    cmd = ["nuclei", "-l", targets_file, "-severity", "medium,high,critical",
                           "-exclude-tags", "dos,fuzz,intrusive,bruteforce", "-rl", "5",
                           "-bs", "10", "-c", "10", "-ept", "ssl", "-o", nuclei_output]
                result = _run_stage_command(state, "nuclei", cmd, "Nuclei scan", output_file=nuclei_output)
                if result is True:
                    state.done("nuclei")
            else:
                print(Fore.YELLOW + " Skipped Nuclei - no usable targets after filtering.")
                finish_empty("nuclei")
        else:
            nuclei_output = p("nuclei_custom_scan.txt" if nuclei_templates else "nuclei.txt")
    else:
        print(Fore.YELLOW + " Skipped Nuclei (select step 6, --with-nuclei or -nt)")

    vuln_file, playbook_file = p("vuln_candidates.txt"), p("oneliners.txt")
    if stage("vuln"):
        cats = vuln_categories or {name for name, _ in PROBES}
        print(f"\n{Fore.YELLOW} Step 7/7 Vulnerability checks - safe probes + playbook")
        print(Fore.YELLOW + "─" * 70)
        print(Fore.CYAN + f" Variants: {', '.join(sorted(cats))}" + (" (deep)" if vuln_deep else ""))
        targets = classify_targets(targets_file or filter_urls_file, target)
        n_manual = write_targets(p("vuln_targets.txt"), targets)
        if n_manual:
            print(Fore.GREEN + " Manual targets -> vuln_targets.txt: "
                  + ", ".join(f"{k}={len(set(v))}" for k, v in targets.items() if v))
        vuln_urls = urls_with_params(targets_file, target, limit=400 if vuln_deep else 150)
        header_urls = header_probe_targets(targets_file, target, existing_urls=vuln_urls, limit=25)
        probe_urls = vuln_urls + header_urls
        if not probe_urls:
            print(Fore.YELLOW + " No in-scope targets to probe, skipping.")
            finish_empty("vuln")
        else:
            if vuln_urls:
                write_playbook(playbook_file, vuln_urls, target)
                print(Fore.GREEN + f" Playbook: oneliners.txt + vuln_urls.txt ({len(vuln_urls)} parameterized URLs)")
            print(Fore.CYAN + f" Probe targets: {len(vuln_urls)} parameterized + {len(header_urls)} header/CORS endpoints")
            run_probes = True
            if sys.stdin.isatty():
                answer = input(Fore.YELLOW + f" Send safe probes to {len(probe_urls)} URLs? [Y/n]: ")
                run_probes = not answer.strip().lower().startswith("n")
            if run_probes:
                try:
                    state.start("vuln")
                    if not resume:
                        progress_file = vuln_file + ".progress.json"
                        if os.path.exists(progress_file):
                            os.remove(progress_file)
                    res = run_checks(probe_urls, vuln_file, categories=cats, deep=vuln_deep,
                                     concurrency=8,
                                     on_progress=lambda i, n, u: print(Fore.CYAN + f"   [{i}/{n}] {u}"),
                                     resume=resume)
                except KeyboardInterrupt:
                    choice = _interrupt_choice()
                    if choice == "quit":
                        raise SystemExit(0)
                    if choice == "pause":
                        raise ScanInterrupted("vuln")
                    if choice in ("skip", "continue"):
                        print(Fore.YELLOW + "Interrupted probes stopped; continuing with later stages.")
                        state.done("vuln")
                        res = None
                    else:
                        raise ScanInterrupted("vuln")
                if res is not None:
                    print(Fore.GREEN + f"\n{res['hits']} candidates -> vuln_candidates.txt")
                    for name, n in sorted(res["counts"].items()):
                        print(Fore.MAGENTA + f"   {name}: {n}")
            else:
                print(Fore.YELLOW + " Probes skipped, playbook only.")
                state.done("vuln")

    findings_file = p("findings.txt")
    findings = []
    if (6 in steps and nuclei_output) or (7 in steps and os.path.exists(vuln_file)):
        findings = write_findings(findings_file, nuclei_output, vuln_file)
    if findings:
        verify = sum(1 for line in findings if "[VERIFY]" in line)
        info = sum(1 for line in findings if "[INFO]" in line)
        print(f"\n{Fore.RED}{Style.BRIGHT} FINDINGS ({len(findings)})")
        print(Fore.CYAN + f"   {verify} need manual verification, {info} informational")
        print(Fore.RED + "─" * 70)
        for line in findings[:20]:
            print(Fore.WHITE + "  " + line)
        if len(findings) > 20:
            print(Fore.CYAN + f"  ... {len(findings) - 20} more in findings.txt")

    print("\n" + Fore.GREEN + Style.BRIGHT + "=" * 70)
    print(Fore.GREEN + Style.BRIGHT + "   RECONNAISSANCE COMPLETED")
    print(Fore.GREEN + Style.BRIGHT + "=" * 70)
    print(f"\n{Fore.CYAN}Results saved in: {output_dir}")
    print("\n" + Fore.CYAN + "Generated files:")

    files = ["subdomain.txt", "priority_hosts.txt", "aktif_sub.txt", "urls.txt", "filter_urls.txt",
             "nuclei_targets.txt", "info.txt", "js.txt", "secret.txt", "js_endpoints.txt",
             "oneliners.txt", "vuln_urls.txt", "vuln_candidates.txt", "vuln_targets.txt", "findings.txt"]
    if nuclei_output:
        files.append(os.path.basename(nuclei_output))
    for f in files:
        if os.path.exists(p(f)):
            print(f"   {Fore.GREEN}{f} ({os.path.getsize(p(f))} bytes)")
        else:
            print(f"   {Fore.YELLOW}{f} (not created - stage skipped or no input)")

    print("\n" + Fore.GREEN + Style.BRIGHT + "=" * 70)
    print(Fore.YELLOW + "Next: open findings.txt, verify, then run oneliners.txt for deeper tests")
    print(Fore.CYAN + "Happy bug hunting!")
    print(Fore.GREEN + Style.BRIGHT + "=" * 70)
