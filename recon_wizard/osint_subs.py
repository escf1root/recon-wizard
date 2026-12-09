"""Passive subdomain collection from public OSINT APIs (no target contact)."""
import json
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 10
_HOST = re.compile(r"[a-z0-9][a-z0-9.-]*")


def _get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 ReconWizard"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.read(20 * 1024 * 1024).decode("utf-8", errors="replace")


def _crtsh(t):
    rows = json.loads(_get(f"https://crt.sh/?q=%25.{t}&output=json"))
    return [n for r in rows for n in r.get("name_value", "").split("\n")]


def _certspotter(t):
    rows = json.loads(_get(
        f"https://api.certspotter.com/v1/issuances?domain={t}&include_subdomains=true&expand=dns_names"))
    return [n for r in rows for n in r.get("dns_names", [])]


def _hackertarget(t):
    return [l.split(",")[0] for l in _get(f"https://api.hackertarget.com/hostsearch/?q={t}").splitlines()]


def _anubis(t):
    return json.loads(_get(f"https://jldc.me/anubis/subdomains/{t}"))


SOURCES = {"crt.sh": _crtsh, "certspotter": _certspotter,
           "hackertarget": _hackertarget, "anubis": _anubis}


def clean(names, target):
    """Normalize, drop wildcards, keep only target and its subdomains."""
    out = set()
    for n in names:
        if not isinstance(n, str):
            continue
        n = n.strip().lower().lstrip("*.")
        if (n == target or n.endswith("." + target)) and _HOST.fullmatch(n):
            out.add(n)
    return out


def collect(target, sources=None):
    """Query all sources in parallel. One failing source never stops the rest.

    Return (subdomains set, {source: count or error string}).
    """
    sources = sources or SOURCES
    subs, report = set(), {}

    def run(item):
        name, fn = item
        try:
            return name, clean(fn(target), target), None
        except Exception as e:  # network, rate limit, bad JSON: skip source
            return name, set(), type(e).__name__

    with ThreadPoolExecutor(max_workers=len(sources)) as pool:
        for name, found, err in pool.map(run, sources.items()):
            subs |= found
            report[name] = err or len(found)
    return subs, report
