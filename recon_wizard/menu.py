"""Interactive menu: pick target link and which steps to run."""
import re
from colorama import Fore, Style

from recon_wizard.utils import normalize_target, is_valid_domain

STEPS = {
    1: "Subdomain enumeration   (subfinder + passive OSINT)",
    2: "Live host probe         (httpx)",
    3: "URL collection          (waybackurls + katana)",
    4: "URL dedup               (uro)",
    5: "Classify + JS analysis  (sensitive files, secrets, endpoints)",
    6: "Nuclei scan             (only on targets you are authorized to test)",
}
DEFAULT_STEPS = {1, 2, 3, 4, 5}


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


def interactive_menu():
    """Ask target, steps, profile. Return (target, steps, profile). Ctrl+C exits."""
    while True:
        raw = input(Fore.CYAN + Style.BRIGHT + "🎯 Target link (e.g. https://example.com): " + Fore.WHITE)
        target = normalize_target(raw)
        if is_valid_domain(target):
            break
        print(Fore.RED + f"❌ Invalid link/domain: {raw!r}")

    print("\n" + Fore.YELLOW + Style.BRIGHT + "Pilih langkah yang dijalankan:")
    for n, label in STEPS.items():
        print(Fore.GREEN + f"  [{n}] " + Fore.WHITE + label)
    print(Fore.CYAN + "  Contoh: 1 2 3 | 1,3,5 | 2-4 | all (default = 1-5, tanpa nuclei)")
    while True:
        steps = parse_steps(input(Fore.CYAN + Style.BRIGHT + "👉 Pilihan: " + Fore.WHITE))
        if steps:
            break
        print(Fore.RED + "❌ Pilihan tidak valid. Gunakan angka 1-6.")

    profiles = {"1": "fast", "2": "balanced", "3": "deep"}
    print("\n" + Fore.YELLOW + Style.BRIGHT + "Profil kecepatan:")
    print(Fore.GREEN + "  [1] fast" + Fore.WHITE + "      cepat, tanpa katana, maks 200 file JS")
    print(Fore.GREEN + "  [2] balanced" + Fore.WHITE + "  (default)")
    print(Fore.GREEN + "  [3] deep" + Fore.WHITE + "      subfinder recursive + katana lebih dalam")
    while True:
        choice = input(Fore.CYAN + Style.BRIGHT + "👉 Profil [2]: " + Fore.WHITE).strip() or "2"
        if choice in profiles:
            break
        print(Fore.RED + "❌ Pilih 1, 2, atau 3.")
    print()
    return target, steps, profiles[choice]
