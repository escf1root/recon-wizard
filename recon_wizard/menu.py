"""Interactive menu: pick target link and which steps to run."""
import re
from colorama import Fore, Style

from recon_wizard.utils import normalize_target, is_valid_domain
from recon_wizard.vuln_checks import VULN_CATEGORIES

STEPS = {
    1: "Subdomain enumeration   (subfinder + OSINT pasif)",
    2: "Live host probe         (httpx)",
    3: "URL collection          (waybackurls + katana)",
    4: "URL dedup               (uro)",
    5: "Classify + JS analysis  (file sensitif, secrets, endpoints)",
    6: "Nuclei scan             (khusus target berizin)",
    7: "Vulnerability checks    (probe aman + manual target + playbook)",
}
DEFAULT_STEPS = {1, 2, 3, 4, 5, 6, 7}
MANUAL_ONLY = {"ssrf", "rce", "graphql"}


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
    print("\n" + Fore.YELLOW + Style.BRIGHT + "Pilih varian pemeriksaan:")
    for n, (name, label) in enumerate(VARIANTS, 1):
        kind = "manual" if name in MANUAL_ONLY else "probe"
        print(Fore.GREEN + f"  [{n:>2}] " + Fore.WHITE + f"{name:<17}" + Fore.CYAN + f"({kind}) " + Fore.WHITE + label)
    print(Fore.GREEN + "  [ d] " + Fore.WHITE + "mode deep (payload loxs + Penetration-List opsional + header ekstra)")
    print(Fore.CYAN + "  Contoh: Enter=all | 1,6,9 | xss,sqli | deep | 1,6 deep")
    while True:
        parsed = parse_variants(input(Fore.CYAN + Style.BRIGHT + "Varian [all]: " + Fore.WHITE))
        if parsed:
            return parsed
        print(Fore.RED + f"Pilihan tidak valid. Gunakan angka 1-{len(VARIANTS)}, nama, all, atau deep.")


def interactive_menu():
    """Ask target and quick mode (or custom steps/variants/profile). Ctrl+C exits."""
    while True:
        raw = input(Fore.CYAN + Style.BRIGHT + "Target domain/URL (contoh: example.com): " + Fore.WHITE)
        target = normalize_target(raw)
        if is_valid_domain(target):
            break
        print(Fore.RED + f"Domain/URL tidak valid: {raw!r}")

    print("\n" + Fore.YELLOW + Style.BRIGHT + "Pilih mode scan:")
    print(Fore.GREEN + "  [1] Full Scan (default)" + Fore.WHITE + "   - Recon + JS + Safe Probes + Nuclei")
    print(Fore.GREEN + "  [2] Recon + Safe Probes" + Fore.WHITE + "   - Recon + JS + Safe Probes (tanpa Nuclei, lebih cepat)")
    print(Fore.GREEN + "  [3] Recon Only" + Fore.WHITE + "            - Subdomain, Live Host, URL, JS saja")
    print(Fore.GREEN + "  [4] Custom" + Fore.WHITE + "                - Pilih langkah (1-7), varian, dan profil manual")
    while True:
        mode = input(Fore.CYAN + Style.BRIGHT + "Mode [1]: " + Fore.WHITE).strip() or "1"
        if mode in ("1", "2", "3", "4"):
            break
        print(Fore.RED + "Pilih 1, 2, 3, atau 4.")

    if mode == "1":
        print()
        return target, set(DEFAULT_STEPS), "balanced", set(VULN_CATEGORIES), False
    if mode == "2":
        print()
        return target, {1, 2, 3, 4, 5, 7}, "balanced", set(VULN_CATEGORIES), False
    if mode == "3":
        print()
        return target, {1, 2, 3, 4, 5}, "balanced", set(VULN_CATEGORIES), False

    print("\n" + Fore.YELLOW + Style.BRIGHT + "Pilih langkah yang dijalankan:")
    for n, label in STEPS.items():
        print(Fore.GREEN + f"  [{n}] " + Fore.WHITE + label)
    print(Fore.CYAN + "  Contoh: Enter=all | 1 2 3 | 1,3,5 | 2-4")
    while True:
        steps = parse_steps(input(Fore.CYAN + Style.BRIGHT + "Langkah [all]: " + Fore.WHITE))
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
