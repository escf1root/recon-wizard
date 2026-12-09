"""Concurrent static JS analysis: secrets + endpoints, SHA-256 content dedup."""
import hashlib
import re
import ssl
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

MAX_BYTES = 5 * 1024 * 1024
TIMEOUT = 15

SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "google_api": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "stripe": re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b"),
    "slack": re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b"),
    "twilio": re.compile(r"\bSK[0-9a-fA-F]{32}\b"),
    "heroku": re.compile(r"(?i)heroku.{0,20}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    "generic_secret": re.compile(
        r"(?i)(?:api[_-]?key|secret|token|passwd|password)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-/+=]{16,})[\"']"
    ),
}
ENDPOINT_RE = re.compile(r"[\"'](/(?:api|v\d+|graphql|rest|internal|admin)[A-Za-z0-9_\-/.{}]*)[\"']")

_CTX = ssl._create_unverified_context()  # recon target certs are often broken


def scan_text(text):
    """Return (secrets {name: set(values)}, endpoints set)."""
    secrets = {}
    for name, rx in SECRET_PATTERNS.items():
        found = {m.group(m.lastindex or 0) for m in rx.finditer(text)}
        if found:
            secrets[name] = found
    return secrets, set(ENDPOINT_RE.findall(text))


def _fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 ReconWizard"})
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=_CTX) as r:
        return r.read(MAX_BYTES)


def _secretfinder(script, url):
    r = subprocess.run([sys.executable, script, "-i", url, "-o", "cli"],
                       capture_output=True, text=True, timeout=30, check=False)
    return r.stdout


def analyze(urls, secret_path, endpoints_path, concurrency=20, secretfinder=None, on_progress=None):
    """Fetch urls concurrently, scan unique bodies once. Return summary dict."""
    seen = {}          # sha256 -> first url
    aliases = {}       # first url -> [dup urls]
    endpoints = set()
    counts = {}
    errors = 0

    def work(url):
        if secretfinder:
            return url, None, _secretfinder(secretfinder, url)
        return url, _fetch(url), None

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool, \
            open(secret_path, "w", encoding="utf-8") as out:
        futures = [pool.submit(work, u) for u in urls]
        for i, fut in enumerate(as_completed(futures), 1):
            try:
                url, body, sf_out = fut.result()
            except Exception:
                errors += 1
                continue
            if on_progress:
                on_progress(i, len(urls), url)
            if sf_out is not None:
                if sf_out.strip():
                    out.write(f"\n{'=' * 60}\nURL: {url}\n{'=' * 60}\n{sf_out}\n")
                continue
            digest = hashlib.sha256(body).hexdigest()
            if digest in seen:
                aliases.setdefault(seen[digest], []).append(url)
                continue
            seen[digest] = url
            secrets, eps = scan_text(body.decode("utf-8", errors="replace"))
            endpoints |= eps
            if secrets:
                out.write(f"\n{'=' * 60}\nURL: {url}\n{'=' * 60}\n")
                for name, vals in sorted(secrets.items()):
                    counts[name] = counts.get(name, 0) + len(vals)
                    for v in sorted(vals):
                        out.write(f"[{name}] {v}\n")
    with open(endpoints_path, "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(endpoints)) + ("\n" if endpoints else ""))
    return {"unique": len(seen), "duplicates": sum(map(len, aliases.values())),
            "errors": errors, "secret_counts": counts, "endpoints": len(endpoints)}
