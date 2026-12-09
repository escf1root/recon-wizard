"""Curated payload corpus from coffinxp/loxs (BSD-3), with optional full corpus.

Built-in files are deduplicated and length-capped. Time-based and heavy SQLi
payloads are intentionally excluded: probes stay non-destructive. Point
RECONWIZARD_LOXS_DIR at a full loxs `payloads/` directory to load more.
"""
import os
import zlib

BUILTIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "payloads")
FILES = {
    "xss": {"builtin": "xss.txt", "loxs": "xss.txt"},
    "polyglot": {"builtin": "xss_pollygots.txt", "loxs": "xsspollygots.txt"},
    "redirect": {"builtin": "open_redirect.txt", "loxs": "or.txt"},
    "lfi": {"builtin": "lfi.txt", "loxs": "lfi.txt"},
}
# AlbusSec/Penetration-List has no license: never bundled, only read at runtime
# when the user points RECONWIZARD_PENLIST_DIR at a local clone.
PENLIST = {
    "xss_pen": [
        "05_Cross_Site_Scripting(XSS)_Vulnerability_Material/XSS-Payload-Level-1.txt",
        "05_Cross_Site_Scripting(XSS)_Vulnerability_Material/Blind-XSS-Payload.txt",
    ],
    "redirect_pen": [
        "03_Open_Redirection_Vulnerability_Material/Open-Redirection-Payloads.txt",
        "03_Open_Redirection_Vulnerability_Material/Open-Redirection-to-XSS-Payload.txt",
    ],
    "lfi_pen": [
        "04_File_Inclusion_Vulnerability_Material/Basic-LFI-Linux-Payloads.txt",
        "04_File_Inclusion_Vulnerability_Material/Advanced-LFI-Linux_Or_Window-Payloads.txt",
    ],
}
_CACHE = {}


def corpus_dir():
    """External loxs payloads dir when configured, else the built-in one."""
    override = os.environ.get("RECONWIZARD_LOXS_DIR")
    return override if override and os.path.isdir(override) else BUILTIN


def penlist_dir():
    override = os.environ.get("RECONWIZARD_PENLIST_DIR")
    return override if override and os.path.isdir(override) else ""


def load(kind):
    """Return the payload tuple for kind, or () when the file is missing."""
    if kind in _CACHE:
        return _CACHE[kind]
    names = FILES.get(kind)
    items = []
    if names:
        source = "loxs" if corpus_dir() != BUILTIN else "builtin"
        try:
            with open(os.path.join(corpus_dir(), names[source]),
                      encoding="utf-8", errors="replace") as f:
                items = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except OSError:
            items = []
    _CACHE[kind] = tuple(items)
    return _CACHE[kind]


def load_penlist(kind):
    """Load an optional local AlbusSec/Penetration-List subset (not bundled)."""
    cache_key = "penlist:" + kind
    if cache_key in _CACHE:
        return _CACHE[cache_key]
    root = penlist_dir()
    items = []
    if root and kind in PENLIST:
        seen = set()
        for rel in PENLIST[kind]:
            try:
                with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#") or line in seen or len(line) > 900:
                            continue
                        seen.add(line)
                        items.append(line)
            except OSError:
                continue
    _CACHE[cache_key] = tuple(items)
    return _CACHE[cache_key]


def sample(kind, key, count):
    """Deterministic slice of the corpus, so scans rotate payloads per URL."""
    return _slice(load(kind), key, count)


def sample_penlist(kind, key, count):
    """Deterministic slice of the optional Penetration-List corpus."""
    return _slice(load_penlist(kind), key, count)


def _slice(items, key, count):
    if not items or count <= 0:
        return ()
    start = zlib.crc32(key.encode("utf-8", "replace")) % len(items)
    return tuple(items[(start + i) % len(items)] for i in range(min(count, len(items))))


def stats():
    return {kind: len(load(kind)) for kind in FILES}


def stats_penlist():
    return {kind: len(load_penlist(kind)) for kind in PENLIST}
