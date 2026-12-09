"""Concurrent static JS analysis: secrets + endpoints, SHA-256 content dedup."""
import hashlib
import json
import math
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin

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
}
GENERIC_SECRET_RE = re.compile(
    r"(?i)([A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|passwd|password))[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-/+=]{20,})[\"']"
)
GENERIC_SECRET_ENTROPY = 3.5
_IGNORE_SECRET_KEY = re.compile(
    r"(?i)(?:csrf|xsrf|captcha|recaptcha|public|publishable|nonce|analytics|gtag|tracking|locale|lang|theme)"
)
_PLACEHOLDER_SUBSTR = (
    "example", "sample", "dummy", "placeholder", "changeme", "your_",
    "insert_", "replace_", "test_", "fake_", "undefined", "000000", "111111", "aaaaaa", "123456",
)
ENDPOINT_RE = re.compile(r"[\"'](/(?:api|v\d+|graphql|rest|internal|admin|auth|oauth)[A-Za-z0-9_\-/.{}]*)[\"']")
_STATIC_EP_EXT = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|map|js|mjs|cjs)$", re.I)
_NON_JS_CT = ("text/html", "image/", "font/", "audio/", "video/", "application/pdf", "application/zip")

_CTX = ssl._create_unverified_context()  # recon target certs are often broken


def _shannon_entropy(value):
    if not value:
        return 0.0
    frequencies = [value.count(char) / len(value) for char in set(value)]
    return -sum(p * math.log2(p) for p in frequencies)


def _is_plausible_secret(key_name, value):
    if _IGNORE_SECRET_KEY.search(key_name or ""):
        return False
    low = value.lower()
    if any(p in low for p in _PLACEHOLDER_SUBSTR):
        return False
    if low.startswith(("http://", "https://", "/")):
        return False
    if len(value) < 20 or len(set(value)) <= 5:
        return False
    classes = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[_\-/+=]"))
    if classes < 2:
        return False
    entropy = _shannon_entropy(value)
    if value.isalpha() and entropy < 4.1:
        return False
    return entropy >= GENERIC_SECRET_ENTROPY


def _line_context(text, needle, width=120):
    idx = text.find(needle)
    if idx < 0:
        return ""
    start = text.rfind("\n", 0, idx) + 1
    end = text.find("\n", idx)
    if end < 0:
        end = len(text)
    line = " ".join(text[start:end].strip().split())
    if len(line) <= width:
        return line
    pos = line.find(needle)
    left = max(0, pos - 30)
    return ("..." if left else "") + line[left:left + width]


def scan_text(text):
    """Return (secrets {name: set(values)}, endpoints set)."""
    secrets = {}
    for name, rx in SECRET_PATTERNS.items():
        found = {m.group(m.lastindex or 0) for m in rx.finditer(text)}
        if found:
            secrets[name] = found
    generic = set()
    for match in GENERIC_SECRET_RE.finditer(text):
        key_name, value = match.group(1), match.group(2)
        if _is_plausible_secret(key_name, value):
            generic.add(value)
    if generic:
        secrets["generic_secret"] = generic
    endpoints = {ep for ep in ENDPOINT_RE.findall(text) if not _STATIC_EP_EXT.search(ep)}
    return secrets, endpoints


class NonJsContentError(ValueError):
    """Raised when a JS URL actually returned HTML/media content."""


def _fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 ReconWizard"})
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=_CTX) as r:
        ct = (r.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if any(ct.startswith(bad) for bad in _NON_JS_CT):
            raise NonJsContentError(ct)
        return r.read(MAX_BYTES)


def _classify_error(exc):
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in (404, 410):
            return "http_404_gone"
        if exc.code in (401, 403):
            return "http_401_403"
        if exc.code == 429:
            return "http_429_rate_limited"
        if 500 <= exc.code < 600:
            return "http_5xx"
        return f"http_{exc.code}"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, ssl.SSLError):
        return "ssl_error"
    if isinstance(exc, urllib.error.URLError):
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return "timeout"
        if isinstance(exc.reason, ssl.SSLError):
            return "ssl_error"
        return "network_error"
    return type(exc).__name__


def _secretfinder(script, url):
    r = subprocess.run([sys.executable, script, "-i", url, "-o", "cli"],
                       capture_output=True, text=True, timeout=30, check=False)
    return r.stdout


def _save_progress(progress_path, completed_urls):
    directory = os.path.dirname(os.path.abspath(progress_path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".js-progress-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(sorted(completed_urls), handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, progress_path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def analyze(urls, secret_path, endpoints_path, concurrency=20, secretfinder=None,
            on_progress=None, resume=False, interrupt_event=None):
    """Fetch urls concurrently, scan unique bodies once. Return summary dict."""
    seen = {}          # sha256 -> first url
    aliases = {}       # first url -> [dup urls]
    endpoints = set()
    counts = {}
    errors = 0
    skipped_non_js = 0
    error_details = {}

    progress_path = secret_path + ".progress.json"
    completed_urls = set()
    if resume and os.path.exists(progress_path):
        try:
            with open(progress_path, encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    completed_urls = set(data)
        except (OSError, ValueError, TypeError):
            completed_urls = set()
    elif not resume:
        _save_progress(progress_path, set())

    if resume and os.path.exists(endpoints_path):
        with open(endpoints_path, encoding="utf-8", errors="replace") as f:
            endpoints |= {line.strip() for line in f if line.strip()}

    pending = [u for u in dict.fromkeys(urls) if u not in completed_urls]
    total_urls = len(pending)

    def work(url):
        if secretfinder:
            return url, None, _secretfinder(secretfinder, url)
        return url, _fetch(url), None

    mode = "a" if resume and os.path.exists(secret_path) else "w"
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool, \
            open(secret_path, mode, encoding="utf-8") as out:
        futures = {pool.submit(work, u): u for u in pending}
        try:
            for i, fut in enumerate(as_completed(futures), 1):
                if interrupt_event is not None and interrupt_event.is_set():
                    for p in futures:
                        p.cancel()
                    raise KeyboardInterrupt
                orig_url = futures[fut]
                try:
                    url, body, sf_out = fut.result()
                except NonJsContentError:
                    skipped_non_js += 1
                    completed_urls.add(orig_url)
                    if i % 10 == 0 or total_urls <= 25:
                        _save_progress(progress_path, completed_urls)
                    continue
                except Exception as exc:
                    errors += 1
                    label = _classify_error(exc)
                    error_details[label] = error_details.get(label, 0) + 1
                    completed_urls.add(orig_url)
                    if i % 10 == 0 or total_urls <= 25:
                        _save_progress(progress_path, completed_urls)
                    continue
                if on_progress:
                    on_progress(i, total_urls, url)
                if sf_out is not None:
                    if sf_out.strip():
                        out.write(f"\n{'=' * 60}\nURL: {url}\n{'=' * 60}\n{sf_out}\n")
                        out.flush()
                    completed_urls.add(orig_url)
                    if i % 10 == 0 or total_urls <= 25:
                        _save_progress(progress_path, completed_urls)
                    continue
                head = body.lstrip()[:120].lower()
                if head.startswith((b"<!doctype html", b"<html")):
                    skipped_non_js += 1
                    completed_urls.add(orig_url)
                    if i % 10 == 0 or total_urls <= 25:
                        _save_progress(progress_path, completed_urls)
                    continue
                digest = hashlib.sha256(body).hexdigest()
                if digest in seen:
                    aliases.setdefault(seen[digest], []).append(url)
                    completed_urls.add(orig_url)
                    if i % 10 == 0 or total_urls <= 25:
                        _save_progress(progress_path, completed_urls)
                    continue
                seen[digest] = url
                text = body.decode("utf-8", errors="replace")
                secrets, eps = scan_text(text)
                endpoints |= {urljoin(url, ep) for ep in eps}
                if secrets:
                    out.write(f"\n{'=' * 60}\nURL: {url}\n{'=' * 60}\n")
                    for name, vals in sorted(secrets.items()):
                        counts[name] = counts.get(name, 0) + len(vals)
                        for v in sorted(vals):
                            ctx = _line_context(text, v)
                            if ctx:
                                out.write(f"[{name}] {v} | context: {ctx}\n")
                            else:
                                out.write(f"[{name}] {v}\n")
                    out.flush()
                completed_urls.add(orig_url)
                if i % 10 == 0 or total_urls <= 25:
                    _save_progress(progress_path, completed_urls)
        except KeyboardInterrupt:
            for p in futures:
                p.cancel()
            _save_progress(progress_path, completed_urls)
            with open(endpoints_path, "w", encoding="utf-8") as f:
                f.write("\n".join(sorted(endpoints)) + ("\n" if endpoints else ""))
            raise
    _save_progress(progress_path, completed_urls)
    with open(endpoints_path, "w", encoding="utf-8") as f:
        f.write("\n".join(sorted(endpoints)) + ("\n" if endpoints else ""))
    return {"unique": len(seen), "duplicates": sum(map(len, aliases.values())),
            "skipped_non_js": skipped_non_js,
            "errors": errors, "error_details": error_details,
            "secret_counts": counts, "endpoints": len(endpoints)}
