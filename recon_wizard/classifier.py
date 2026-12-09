"""Single-pass URL classification and noise filtering."""
import os
import re
from urllib.parse import parse_qsl, urlsplit

SENSITIVE_EXT = (
    ".log", ".cache", ".secret", ".db", ".sqlite", ".sql", ".backup", ".bak",
    ".old", ".swp", ".yml", ".yaml", ".toml", ".env", ".config", ".conf",
    ".gz", ".tgz", ".rar", ".zip", ".7z", ".pem",
)

STATIC_EXT_RE = re.compile(
    r"\.(?:js|mjs|cjs|map|css|less|scss|png|jpe?g|gif|svg|ico|webp|avif|bmp|tiff?|"
    r"woff2?|ttf|eot|otf|mp[34]|wav|ogg|webm|flv|swf|pdf|zip|gz|tgz|7z|tar|rar|wasm)$",
    re.I,
)
NOISE_PATH_RE = re.compile(
    r"/(?:cdn-cgi/|_next/static/|_nuxt/|_static/\?\?|wp-includes/js/|"
    r"wp-content/(?:cache|themes|plugins)/.*\.(?:js|css|png|jpe?g|svg|gif|webp)|"
    r"static/(?:js|css|img|images|fonts)/)",
    re.I,
)
TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
    "fbclid", "gclid", "dclid", "msclkid", "_ga", "_gid", "_gl",
    "mc_cid", "mc_eid", "__cf_chl_tk", "__cf_chl_rt_tk", "cachebuster", "_t",
}

PRIORITY_WORDS = {"api", "dev", "stg", "stage", "staging", "test", "uat", "admin", "portal",
                  "vpn", "auth", "internal", "sso", "graphql", "demo", "pre"}


def is_noise_url(url):
    """True for static assets, JS bundles, and CDN challenge/cache paths."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return True
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return True
    if STATIC_EXT_RE.search(parts.path) or NOISE_PATH_RE.search(parts.path + ("?" + parts.query if parts.query else "")):
        return True
    return False


def meaningful_params(query):
    """Return ordered unique query parameter names excluding tracking/cache-buster noise."""
    seen = set()
    out = []
    for key, _ in parse_qsl(query, keep_blank_values=True):
        if not key or key.lower() in TRACKING_PARAMS or key in seen:
            continue
        seen.add(key)
        out.append(key)
    return out


def url_shape(url):
    """Canonical deduplication key ignoring parameter values and tracking keys."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    params = tuple(sorted(meaningful_params(parts.query)))
    return (parts.scheme.lower(), host, port, parts.path or "/", params)


def compile_exclude(pattern):
    """Compile comma-separated regex/substring exclusions into a regex or None."""
    if not pattern:
        return None
    parts = [p.strip() for p in str(pattern).split(",") if p.strip()]
    if not parts:
        return None
    try:
        return re.compile("|".join(parts), re.I)
    except re.error:
        return re.compile("|".join(re.escape(p) for p in parts), re.I)


def filter_app_urls(src, dst, target=None, limit=None, extra_files=None, exclude=None,
                    live_hosts=None):
    """Write deduplicated non-static application URLs for Nuclei/probes. Return count."""
    seen_shapes = set()
    n = 0
    rx_exclude = compile_exclude(exclude) if isinstance(exclude, str) else exclude
    sources = [p for p in ([src] + list(extra_files or ())) if p and os.path.exists(p)]
    if not sources:
        with open(dst, "w", encoding="utf-8"):
            pass
        return 0
    with open(dst, "w", encoding="utf-8") as fout:
        for path in sources:
            with open(path, encoding="utf-8", errors="replace") as fin:
                for line in fin:
                    url = line.strip()
                    if not url or is_noise_url(url):
                        continue
                    if rx_exclude and rx_exclude.search(url):
                        continue
                    parts = urlsplit(url)
                    host = (parts.hostname or "").lower().rstrip(".")
                    if target and host != target and not host.endswith("." + target):
                        continue
                    if live_hosts and host not in live_hosts:
                        continue
                    shape = url_shape(url)
                    if shape in seen_shapes:
                        continue
                    seen_shapes.add(shape)
                    fout.write(url + "\n")
                    n += 1
                    if limit and n >= limit:
                        return n
    return n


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
