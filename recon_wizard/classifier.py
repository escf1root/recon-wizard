"""Single-pass URL classification. Replaces cat|grep|tee shell pipes."""
import re
from urllib.parse import urlsplit

SENSITIVE_EXT = (
    ".log", ".cache", ".secret", ".db", ".sqlite", ".sql", ".backup", ".bak",
    ".old", ".swp", ".yml", ".yaml", ".toml", ".env", ".config", ".conf",
    ".gz", ".tgz", ".rar", ".zip", ".7z", ".pem",
)


PRIORITY_WORDS = {"api", "dev", "stg", "stage", "staging", "test", "uat", "admin", "portal",
                  "vpn", "auth", "internal", "sso", "graphql", "demo", "pre"}


def priority_hosts(src, dst, target):
    """Write hosts whose left part contains a priority word as a token. Return count."""
    n = 0
    with open(src, encoding="utf-8", errors="replace") as fin, open(dst, "w", encoding="utf-8") as fout:
        for line in fin:
            host = line.strip().lower()
            left = host[:-len(target)] if host.endswith(target) else host
            if PRIORITY_WORDS.intersection(re.split(r"[.\-_0-9]+", left)):
                fout.write(host + "\n")
                n += 1
    return n


def classify_url(url):
    """Return 'js', 'sensitive' or None. JS check ignores query string."""
    try:
        path = urlsplit(url).path.lower()
    except ValueError:
        return None
    if path.endswith(".js"):
        return "js"
    if path.endswith(SENSITIVE_EXT):
        return "sensitive"
    return None


def classify_file(src, info_path, js_path):
    """Read src once, write unique sensitive and JS URLs. Return (n_info, n_js)."""
    seen = set()
    n_info = n_js = 0
    with open(src, encoding="utf-8", errors="replace") as fin, \
            open(info_path, "w", encoding="utf-8") as finfo, \
            open(js_path, "w", encoding="utf-8") as fjs:
        for line in fin:
            url = line.strip()
            if not url or url in seen:
                continue
            seen.add(url)
            kind = classify_url(url)
            if kind == "js":
                fjs.write(url + "\n")
                n_js += 1
            elif kind == "sensitive":
                finfo.write(url + "\n")
                n_info += 1
    return n_info, n_js
