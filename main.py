"""
ReconWizard - Automated reconnaissance toolkit
Copyright (C) 2025 Escape

This program is free software: you can redistribute it and/or modify
it under the terms of the MIT License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
MIT License for more details.

You should have received a copy of the MIT License
along with this program. If not, see <https://opensource.org/licenses/MIT >.
"""

import os
import sys
import argparse
import logging
from urllib.parse import urlsplit
from colorama import init, Fore, Style


init(autoreset=True)


logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        
        logging.StreamHandler(sys.stdout)  
    ]
)

from recon_wizard.utils import clear_screen, print_3d_banner, print_author_banner, is_valid_domain, normalize_target
from recon_wizard.checks import check_required_tools
from recon_wizard.recon import run_recon, ScanInterrupted
from recon_wizard.menu import interactive_menu, parse_steps, parse_variants
from recon_wizard.vuln_checks import VULN_CATEGORIES, configure_rate, run_checks, write_findings
from recon_wizard.state import load_config

def print_colored_help():
    print(Fore.CYAN + Style.BRIGHT + "Automated Reconnaissance Tool")
    print("\n" + Fore.YELLOW + "Usage:")
    print(Fore.WHITE + "  python3 main.py                    (interactive menu)")
    print(Fore.WHITE + "  python3 main.py <link> [OPTIONS]   (e.g. https://example.com or example.com)\n")

    print(Fore.YELLOW + "Options:")
    print(Fore.GREEN + "  -t, --target TARGET" + Fore.WHITE + "\t\tTarget domain to scan (e.g., example.com)")
    print(Fore.GREEN + "  -o, --output-dir OUTPUT_DIR" + Fore.WHITE + "\tDirectory to save results (default: ./results)")
    print(Fore.GREEN + "  -sf, --secretfinder-path PATH" + Fore.WHITE + "\tPath to SecretFinder.py script (optional; built-in analyzer if omitted)")
    print(Fore.GREEN + "  -c, --concurrency N" + Fore.WHITE + "\t\tParallel workers for JS analysis (default: 20)")
    print(Fore.GREEN + "  -nt, --nuclei-templates PATH" + Fore.WHITE + "\tPath to custom Nuclei templates directory.")
    print(Fore.WHITE + "\t\t\t\tIf not provided, default Nuclei templates are used.")
    print(Fore.GREEN + "  -p, --profile P" + Fore.WHITE + "\t\t\tfast | balanced (default) | deep")
    print(Fore.GREEN + "  --resume" + Fore.WHITE + "\t\t\tResume using state.json in output dir")
    print(Fore.GREEN + "  --resume-from DIR" + Fore.WHITE + "\t\tContinue saved scan using DIR/state.json settings")
    print(Fore.GREEN + "  --continue-last" + Fore.WHITE + "\t\tFind latest results/state.json in current directory and resume")
    print(Fore.GREEN + "  --steps LIST" + Fore.WHITE + "\t\t\tRun only chosen steps, e.g. 1,2,3 (1-7; 6 = Nuclei, 7 = safe probes)")
    print(Fore.GREEN + "  --vuln LIST" + Fore.WHITE + "\t\t\tVuln variants: xss,html_injection,ssrf,rce,graphql,sqli,ssti,lfi,open_redirect,cors,crlf,oauth,deserialization,header_injection | all | deep")
    print(Fore.GREEN + "  --test-url URL" + Fore.WHITE + "\t\t\tTest a URL directly, skips recon (comma-separated)")
    print(Fore.GREEN + "  --param NAME" + Fore.WHITE + "\t\t\tOnly inject into these query parameters (comma-separated)")
    print(Fore.GREEN + "  --deep" + Fore.WHITE + "\t\t\tUse extended payload corpus (xss, redirect, lfi, extra headers)")
    print(Fore.GREEN + "  --probe-rate N" + Fore.WHITE + "\t\t\tCap native probe traffic at N requests/second (0 = off)")
    print(Fore.GREEN + "  --exclude REGEX" + Fore.WHITE + "\t\tDrop matching URLs before Nuclei/probes (comma-separated)")
    print(Fore.GREEN + "  --with-nuclei" + Fore.WHITE + "\t\t\tRun Nuclei scan (no prompt; implied by -nt)")
    print(Fore.GREEN + "  --no-osint" + Fore.WHITE + "\t\t\tSkip passive OSINT subdomain APIs")
    print(Fore.GREEN + "  --no-katana" + Fore.WHITE + "\t\t\tSkip Katana crawling")
    print(Fore.GREEN + "  -h, --help" + Fore.WHITE + "\t\t\tShow this help message and exit\n")

    print(Fore.MAGENTA + "Example:")
    print(Fore.CYAN + " python3 main.py -t example.com -o ./domain -sf /path/to/secretfinder/\n")

def main():
    clear_screen()
    print_3d_banner()
    print("\n")
    print_author_banner()
    print()

    if "-h" in sys.argv or "--help" in sys.argv:
        print_colored_help()
        sys.exit(0)

    parser = argparse.ArgumentParser(add_help=False)  
    parser.add_argument('url', nargs='?', help=argparse.SUPPRESS)
    parser.add_argument('-t', '--target', help=argparse.SUPPRESS)
    parser.add_argument('-o', '--output-dir', default='./results', help=argparse.SUPPRESS)
    parser.add_argument('-sf', '--secretfinder-path', default=None, help=argparse.SUPPRESS)
    parser.add_argument('-c', '--concurrency', type=int, default=20, help=argparse.SUPPRESS)
    parser.add_argument('--with-nuclei', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--no-osint', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--no-katana', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('-p', '--profile', choices=['fast', 'balanced', 'deep'], default='balanced', help=argparse.SUPPRESS)
    parser.add_argument('--resume', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--resume-from', metavar='DIR', help=argparse.SUPPRESS)
    parser.add_argument('--continue-last', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--steps', help=argparse.SUPPRESS)
    parser.add_argument('--vuln', help=argparse.SUPPRESS)
    parser.add_argument('--test-url', help=argparse.SUPPRESS)
    parser.add_argument('--param', help=argparse.SUPPRESS)
    parser.add_argument('--deep', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--probe-rate', type=float, default=0.0, help=argparse.SUPPRESS)
    parser.add_argument('--exclude', help=argparse.SUPPRESS)
    parser.add_argument('-nt', '--nuclei-templates', help=argparse.SUPPRESS)

    args = parser.parse_args()

    if args.continue_last:
        candidates = []
        for root, dirs, files in os.walk(os.getcwd()):
            dirs[:] = [d for d in dirs if d not in {".git", ".venv", "__pycache__"}]
            if "state.json" in files:
                path = os.path.join(root, "state.json")
                candidates.append((os.path.getmtime(path), os.path.dirname(path)))
        if not candidates:
            parser.error("No state.json found under the current directory")
        args.resume_from = max(candidates)[1]

    if args.resume_from:
        args.output_dir = args.resume_from
        args.resume = True
        saved = load_config(args.output_dir)
        raw_target = args.target or args.url or saved.get("target")
        if not raw_target:
            parser.error("No saved target found; pass --target with --resume-from DIR")
        args.target = raw_target
        args.target = args.target or saved.get("target")
        args.profile = saved.get("profile", args.profile)
        args.steps = args.steps or ",".join(map(str, saved.get("steps", [])))
        saved_cats = saved.get("vuln_categories", [])
        if not args.vuln and saved_cats:
            args.vuln = ",".join(saved_cats)
        args.deep = args.deep or saved.get("vuln_deep", False)
        args.with_nuclei = args.with_nuclei or saved.get("with_nuclei", False)
        args.no_osint = args.no_osint or not saved.get("osint", True)
        args.no_katana = args.no_katana or not saved.get("use_katana", True)
        args.concurrency = args.concurrency if args.concurrency != 20 else saved.get("concurrency", 20)
        saved_templates = saved.get("nuclei_templates")
        saved_secretfinder = saved.get("secretfinder_script")
        args.probe_rate = args.probe_rate or saved.get("probe_rate") or 0.0
        args.exclude = args.exclude or saved.get("url_exclude")
        args.nuclei_templates = args.nuclei_templates or (saved_templates if saved_templates and os.path.exists(saved_templates) else None)
        args.secretfinder_path = args.secretfinder_path or (saved_secretfinder if saved_secretfinder and os.path.exists(saved_secretfinder) else None)

    raw_target = args.target or args.url
    vuln_categories, vuln_deep = set(VULN_CATEGORIES), False
    if args.vuln:
        parsed = parse_variants(args.vuln)
        if not parsed:
            parser.error("--vuln must be a supported category, all, or deep")
        vuln_categories, vuln_deep = parsed
    if args.deep:
        vuln_deep = True
    steps = None
    if args.steps:
        steps = parse_steps(args.steps)
        if not steps:
            parser.error("--steps must be numbers 1-7, e.g. --steps 1,2,3")
    elif args.resume_from and saved.get("steps"):
        steps = set(saved["steps"])
    if args.test_url:
        urls = [u.strip() for u in args.test_url.split(",") if u.strip()]
        bad = [u for u in urls
               if urlsplit(u).scheme not in ("http", "https") or not urlsplit(u).hostname]
        if not urls or bad:
            print(Fore.RED + f"Invalid --test-url: {bad or args.test_url!r}")
            sys.exit(1)
        os.makedirs(args.output_dir, exist_ok=True)
        vuln_file = os.path.join(args.output_dir, "vuln_candidates.txt")
        findings_file = os.path.join(args.output_dir, "findings.txt")
        configure_rate(args.probe_rate)
        if args.probe_rate:
            print(Fore.CYAN + f" Probe rate limit: {args.probe_rate} requests/second")
        print(Fore.CYAN + f"Direct test: {len(urls)} URL(s), variants: "
              + ", ".join(sorted(vuln_categories)) + (" (deep)" if vuln_deep else ""))
        if args.param:
            print(Fore.CYAN + f" Parameter: {args.param}")
        res = run_checks(urls, vuln_file, categories=vuln_categories, deep=vuln_deep,
                         param=args.param, concurrency=4,
                         on_progress=lambda i, n, u: print(Fore.CYAN + f"   [{i}/{n}] {u}"))
        findings = write_findings(findings_file, None, vuln_file)
        print(Fore.GREEN + f"\n{res['hits']} candidates -> {vuln_file}")
        for name, n in sorted(res["counts"].items()):
            print(Fore.MAGENTA + f"   {name}: {n}")
        if findings:
            verify = sum(1 for line in findings if "[VERIFY]" in line)
            print(Fore.CYAN + f"   {verify} need manual verification, {len(findings) - verify} informational")
        for line in findings[:30]:
            print(Fore.WHITE + "  " + line)
        if not findings:
            print(Fore.YELLOW + " No candidates from the selected probes.")
        sys.exit(0)

    if not raw_target:
        try:
            raw_target, steps, args.profile, vuln_categories, vuln_deep = interactive_menu()
        except (KeyboardInterrupt, EOFError):
            print("\n" + Fore.YELLOW + " Cancelled")
            sys.exit(0)
    if args.vuln or args.deep:
        steps = (steps or {1, 2, 3, 4, 5}) | {7}
    args.target = normalize_target(raw_target)

    
    if not is_valid_domain(args.target):
        error_msg = f"Invalid domain format: {args.target}"
        print(Fore.RED + error_msg)
        logging.error(error_msg)
        sys.exit(1)
    logging.info(f"Target domain validated: {args.target}")

    try:
        
        logging.info("Checking required tools...")
        check_required_tools(steps or {1, 2, 3, 4, 5, 7})
        logging.info("Required tools for the selected steps are available.")

        
        output_dir = args.output_dir
        logging.info(f"Setting up output directory: {output_dir}")

        if not os.path.exists(output_dir):
            try:
                os.makedirs(output_dir)
                logging.info(f"Created output directory: {output_dir}")
                print(Fore.GREEN + f"Created directory: {output_dir}")
            except PermissionError:
                error_msg = f"Permission denied: Cannot create directory '{output_dir}'. Check path and permissions (e.g., use './{output_dir}' instead of '/{output_dir}' if not using sudo)."
                print(Fore.RED + error_msg)
                logging.critical(error_msg)
                sys.exit(1)
            except Exception as e:
                error_msg = f"Failed to create directory '{output_dir}': {e}"
                print(Fore.RED + error_msg)
                logging.critical(error_msg)
                sys.exit(1)
        else:
            logging.info(f"Using existing output directory: {output_dir}")
            print(Fore.GREEN + f"Using existing directory: {output_dir}")

        
        secretfinder_path_arg = args.secretfinder_path
        secretfinder_script = None
        logging.info(f"Validating SecretFinder script path: {secretfinder_path_arg}")

        if secretfinder_path_arg is None:
            print(Fore.YELLOW + " Using built-in JS analyzer (no SecretFinder)")
        elif os.path.isfile(secretfinder_path_arg):
            
            secretfinder_script = secretfinder_path_arg
            logging.info(f"SecretFinder script provided directly: {secretfinder_script}")
        elif os.path.isdir(secretfinder_path_arg):
            
            possible_script_paths = [
                os.path.join(secretfinder_path_arg, 'SecretFinder.py'),
                os.path.join(secretfinder_path_arg, 'secretfinder.py'),
                os.path.join(secretfinder_path_arg, 'SecretFinder', 'SecretFinder.py'), 
                os.path.join(secretfinder_path_arg, 'secretfinder', 'secretfinder.py'),
            ]
            found_script = False
            for path in possible_script_paths:
                if os.path.isfile(path):
                    secretfinder_script = path
                    logging.info(f"Found SecretFinder script in directory: {secretfinder_script}")
                    found_script = True
                    break

            if not found_script:
                error_msg = f"SecretFinder.py not found in directory: {secretfinder_path_arg}. Looked for common names like SecretFinder.py, secretfinder.py, etc."
                print(Fore.RED + error_msg)
                logging.critical(error_msg)
                sys.exit(1)
        else:
            error_msg = f"Path does not exist or is not a file/directory: {secretfinder_path_arg}"
            print(Fore.RED + error_msg)
            logging.critical(error_msg)
            sys.exit(1)

        if secretfinder_script:
            logging.info(f"SecretFinder script validated: {secretfinder_script}")
            print(Fore.GREEN + f"SecretFinder script: {secretfinder_script}")

        
        nuclei_templates = args.nuclei_templates
        if nuclei_templates:
            logging.info(f"Validating Nuclei templates path: {nuclei_templates}")
            if not os.path.exists(nuclei_templates):
                error_msg = f"Nuclei templates directory not found: {nuclei_templates}"
                print(Fore.RED + error_msg)
                logging.critical(error_msg)
                sys.exit(1)
            if not os.path.isdir(nuclei_templates):
                error_msg = f"Nuclei templates path is not a directory: {nuclei_templates}"
                print(Fore.RED + error_msg)
                logging.critical(error_msg)
                sys.exit(1)
            logging.info(f"Nuclei templates validated: {nuclei_templates}")
            print(Fore.GREEN + f" Nuclei templates: {nuclei_templates}")
        else:
            logging.info("No custom Nuclei templates specified. Using default templates.")
            print(Fore.YELLOW + " Using default Nuclei templates")

        print(Fore.GREEN + f"Target set: {args.target}")
        print("\n")

        
        logging.info("Starting reconnaissance process...")
        run_recon(args.target, output_dir, secretfinder_script, nuclei_templates, args.concurrency,
                  args.with_nuclei, not args.no_osint, not args.no_katana,
                  args.profile, args.resume, steps, vuln_categories, vuln_deep,
                  probe_rate=args.probe_rate, url_exclude=args.exclude)
        logging.info("Reconnaissance process completed.")

    except ScanInterrupted as e:
        print(Fore.YELLOW + f"Scan paused at '{e}'. Resume with: python3 main.py --resume-from \"{output_dir}\"")
        sys.exit(2)

    except KeyboardInterrupt:
        print("\n\n" + Fore.YELLOW + " Process interrupted by user (Ctrl+C)")
        logging.warning("Process interrupted by user.")
        sys.exit(0)
    except Exception as e:
        error_msg = f"\n{Fore.RED}Unexpected error occurred: {e}"
        print(error_msg)
        logging.critical(f"Unexpected error: {e}", exc_info=True) 
        sys.exit(1)

if __name__ == "__main__":
    main()
