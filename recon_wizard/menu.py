"""Interactive menu: pick target link and which steps to run."""
import re
from colorama import Fore, Style

from recon_wizard.utils import normalize_target, is_valid_domain
from recon_wizard.vuln_checks import VULN_CATEGORIES

STEPS = {
    1: "Subdomain enumeration   (subfinder + passive OSINT)",
    2: "Live host probe         (httpx)",
    3: "URL collection          (waybackurls + katana)",
    4: "URL dedup               (uro)",
    5: "Classify + JS analysis  (sensitive files, secrets, endpoints)",
    6: "Nuclei scan             (only on targets you are authorized to test)",
    7: "Vulnerability checks    (safe native probes + one-liner playbook)",
}
DEFAULT_STEPS = {1, 2, 3, 4, 5, 6, 7}


def parse_steps(text):
    """'1 2 3', '1,3', '2-4', 'all' or '' -> set of ints. None if invalid."""
    text = text.strip().lower()
    if text in ("", "all", "a"):
        return set(DEFAULT_STEPS)
    out = set()
    for tok in re.split(r"[\s,]+", text):
        m = re.fullmatch(r"(\d)(?:-(\d))?", tok)
        if not m:
            return None
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if lo > hi:
            return None
        out |= set(range(lo, hi + 1))
    return out if out and out <= set(STEPS) else None


VARIANTS = [(name, label) for name, label in VULN_CATEGORIES.items()]


def parse_variants(text):
    """'1 3', 'xss,sqli', 'all', 'deep', '1 3 deep' -> (categories, deep)."""
    tokens = [t for t in re.split(r"[\s,]+", text.strip().lower()) if t]
    if not tokens:
        return set(VULN_CATEGORIES), False
    deep = any(t in ("deep", "d") for t in tokens)
    use_all = any(t in ("all", "a") for t in tokens)
    out = set()
    for tok in tokens:
        if tok in ("deep", "d", "all", "a"):
            continue
        if tok.isdigit():
            n = int(tok)
            if not 1 <= n <= len(VARIANTS):
                return None
            out.add(VARIANTS[n - 1][0])
        elif tok in VULN_CATEGORIES:
            out.add(tok)
        else:
            return None
    if use_all or (deep and not out):
        out = set(VULN_CATEGORIES)
    return (out, deep) if out else None


def choose_variants():
    """Ask which vulnerability categories to test. Return (categories, deep)."""
    print("\n" + Fore.YELLOW + Style.BRIGHT + "Pilih varian yang diperiksa:")
    for n, (name, label) in enumerate(VARIANTS, 1):
        print(Fore.GREEN + f"  [{n}] " + Fore.WHITE + f"{label}  ({name})")
    print(Fore.GREEN + "  [d] " + Fore.WHITE + "payload loxs + Penetration-List optional corpus (XSS, redirect, LFI)")
    print(Fore.CYAN + "  Contoh: 1 3 | xss,sqli | all | deep | 1,2 deep")
    while True:
        parsed = parse_variants(input(Fore.CYAN + Style.BRIGHT + "Varian [all]: " + Fore.WHITE))
        if parsed:
            return parsed
        print(Fore.RED + f"Pilihan tidak valid. Gunakan angka 1-{len(VARIANTS)}, nama, all, atau deep.")


def interactive_menu():
    """Ask target, steps, variants, profile. Return them. Ctrl+C exits."""
    while True:
        raw = input(Fore.CYAN + Style.BRIGHT + "Target link (e.g. https://example.com): " + Fore.WHITE)
        target = normalize_target(raw)
        if is_valid_domain(target):
            break
        print(Fore.RED + f"Invalid link/domain: {raw!r}")

    print("\n" + Fore.YELLOW + Style.BRIGHT + "Pilih langkah yang dijalankan:")
    for n, label in STEPS.items():
        print(Fore.GREEN + f"  [{n}] " + Fore.WHITE + label)
    print(Fore.CYAN + "  Contoh: 1 2 3 | 1,3,5 | 2-4 | all (default 1-7: nuclei + cek kerentanan)")
    while True:
        steps = parse_steps(input(Fore.CYAN + Style.BRIGHT + "Pilihan: " + Fore.WHITE))
        if steps:
            break
        print(Fore.RED + "Pilihan tidak valid. Gunakan angka 1-7.")

    variants, vuln_deep = set(VULN_CATEGORIES), False
    if 7 in steps:
        variants, vuln_deep = choose_variants()

    profiles = {"1": "fast", "2": "balanced", "3": "deep"}
    print("\n" + Fore.YELLOW + Style.BRIGHT + "Profil kecepatan:")
    print(Fore.GREEN + "  [1] fast" + Fore.WHITE + "      cepat, tanpa katana, maks 200 file JS")
    print(Fore.GREEN + "  [2] balanced" + Fore.WHITE + "  (default)")
    print(Fore.GREEN + "  [3] deep" + Fore.WHITE + "      subfinder recursive + katana lebih dalam")
    while True:
        choice = input(Fore.CYAN + Style.BRIGHT + "Profil [2]: " + Fore.WHITE).strip() or "2"
        if choice in profiles:
            break
        print(Fore.RED + "Pilih 1, 2, atau 3.")
    print()
    return target, steps, profiles[choice], variants, vuln_deep
