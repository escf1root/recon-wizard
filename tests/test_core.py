"""Run: python tests/test_core.py"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from recon_wizard.utils import is_valid_domain
from recon_wizard.classifier import classify_url, classify_file
from recon_wizard.js_analyzer import scan_text, analyze
from recon_wizard.recon import run_command


def test_domain():
    assert is_valid_domain("example.com") and is_valid_domain("a-b.sub.example.co")
    for bad in ("..com", "-a.com", "a-.com", "a.com;id", "$(x).com", "nodot", "a.c", "a" * 64 + ".com"):
        assert not is_valid_domain(bad), bad


def test_classify():
    assert classify_url("https://x.com/app.js?v=1") == "js"
    assert classify_url("https://x.com/a.json") is None
    assert classify_url("https://x.com/login.jsp") is None
    assert classify_url("https://x.com/dump.sql") == "sensitive"
    assert classify_url("https://x.com/login") is None  # old grep ".log" matched this


def test_scan():
    s, e = scan_text('k="AKIAABCDEFGHIJKLMNOP"; fetch("/api/v1/users"); var x="/graphql"')
    assert "aws_access_key" in s and "/api/v1/users" in e and "/graphql" in e


def test_generic_secret_confidence():
    s, _ = scan_text('const token = "developmenttoken123";')
    assert "generic_secret" not in s
    s, _ = scan_text('const token = "a9K2mP7qR4vX8zB3nC6d";')
    assert s["generic_secret"] == {"a9K2mP7qR4vX8zB3nC6d"}


def test_xss_requires_executable_reflection_context():
    from unittest.mock import patch
    from recon_wizard.vuln_checks import probe_xss
    url = "https://example.com/?q=x"
    baseline = (200, {}, b"baseline")
    encoded = (200, {}, b"&lt;script&gt;rwcanary()&lt;/script&gt;")
    with patch("recon_wizard.vuln_checks._fetch", side_effect=[baseline, encoded]):
        assert probe_xss(url) is None
    with patch("recon_wizard.vuln_checks._fetch", side_effect=[baseline, (200, {}, b"q=rwcanary7f3a")]):
        assert probe_xss(url) is None


def test_classify_file_and_analyze_dedup():
    d = tempfile.mkdtemp()
    src = os.path.join(d, "u.txt")
    with open(src, "w") as f:
        f.write("https://x.com/a.js\nhttps://x.com/a.js\nhttps://x.com/b.sql\nhttps://x.com/c.json\n")
    assert classify_file(src, os.path.join(d, "i"), os.path.join(d, "j")) == (1, 1)
    import recon_wizard.js_analyzer as ja
    ja._fetch = lambda url: b'var k="AKIAABCDEFGHIJKLMNOP";'  # identical body for all
    r = analyze(["https://x/1.js", "https://x/2.js", "https://x/3.js"],
                os.path.join(d, "s"), os.path.join(d, "e"), 4)
    assert r["unique"] == 1 and r["duplicates"] == 2 and r["secret_counts"] == {"aws_access_key": 1}


def test_no_shell_injection():
    d = tempfile.mkdtemp()
    marker = os.path.join(d, "pwned")
    evil = "https://x.com/a.js?x=$(echo hi > %s)&y=;touch %s" % (marker, marker)
    run_command([sys.executable, "-c", "import sys; print(sys.argv[1])", evil], "t")
    assert not os.path.exists(marker)


def test_osint_and_priority():
    from recon_wizard.osint_subs import clean, collect
    from recon_wizard.classifier import priority_hosts
    from recon_wizard.recon import _merge_lines
    got = clean(["*.A.example.com", "evil.com", "x.example.com.evil.com", "example.com", 5], "example.com")
    assert got == {"a.example.com", "example.com"}
    subs, rep = collect("example.com", {"ok": lambda t: ["api.example.com"], "bad": lambda t: 1 / 0})
    assert subs == {"api.example.com"} and rep == {"ok": 1, "bad": "ZeroDivisionError"}
    d = tempfile.mkdtemp()
    f, o = os.path.join(d, "s"), os.path.join(d, "p")
    assert _merge_lines(f, {"api.example.com", "www.example.com", "dev-1.example.com"}) == 3
    assert priority_hosts(f, o, "example.com") == 2  # api, dev-1; www not


def test_normalize_target():
    from recon_wizard.utils import normalize_target
    for raw in ("https://Example.com/a?b=1", "example.com", "http://example.com:8080/", "  example.com/x "):
        assert normalize_target(raw) == "example.com", raw


def test_state_resume():
    from recon_wizard.state import State, load_config
    path = os.path.join(tempfile.mkdtemp(), "state.json")
    s = State(path)
    s.done("httpx")
    assert State(path, resume=True).skip("httpx")
    assert not State(path, resume=False).skip("httpx")
    assert not State(path, resume=True).skip("uro")
    s.start("katana")
    s.save_config({"target": "example.com", "steps": [1, 2, 7]})
    assert State(path, resume=True).data["running"] == "katana"
    assert load_config(os.path.dirname(path))["target"] == "example.com"
    s.done("katana")
    assert State(path, resume=True).skip("katana")


def test_resume_reopens_incomplete_stages():
    from recon_wizard.state import State
    path = os.path.join(tempfile.mkdtemp(), "state.json")
    s = State(path)
    s.done("subdomains")
    s.done("httpx")
    s.start("wayback")
    s.reopen_incomplete()
    resumed = State(path, resume=True)
    assert resumed.skip("subdomains") and resumed.skip("httpx")
    assert not resumed.skip("wayback") and not resumed.skip("uro")


def test_interrupt_choices():
    from recon_wizard.recon import _interrupt_choice
    from unittest.mock import patch
    for text, expected in (("c", "continue"), ("s", "skip"), ("p", "pause"), ("q", "quit")):
        with patch("builtins.input", return_value=text):
            assert _interrupt_choice() == expected


def test_resumable_probe_output():
    from recon_wizard.vuln_checks import run_checks
    from unittest.mock import patch
    path = os.path.join(tempfile.mkdtemp(), "findings.txt")
    url = "http://127.0.0.1:1/?x=1"
    with patch("recon_wizard.vuln_checks.check_url", return_value=[("xss", "test evidence")]):
        run_checks([url], path, categories={"xss"}, concurrency=1)
        run_checks([url], path, categories={"xss"}, concurrency=1, resume=True)
    lines = open(path, encoding="utf-8").read().splitlines()
    assert lines == ["# Safe probe results. Verify manually before reporting.",
                     f"[xss] {url} | test evidence"]


def test_parse_steps():
    from recon_wizard.menu import parse_steps
    assert parse_steps("1 2 3") == {1, 2, 3} and parse_steps("1,3,5") == {1, 3, 5}
    assert parse_steps("2-4") == {2, 3, 4} and parse_steps("") == {1, 2, 3, 4, 5, 6, 7}
    assert parse_steps("all") == {1, 2, 3, 4, 5, 6, 7} and parse_steps("6") == {6}
    for bad in ("0", "8", "a b", "4-2", "1;2", "12"):
        assert parse_steps(bad) is None, bad


def test_variants_and_findings():
    from recon_wizard.menu import parse_variants
    all_cats = {"xss", "html_injection", "ssrf", "rce", "graphql", "sqli", "ssti",
                "lfi", "open_redirect", "cors", "crlf", "oauth", "deserialization",
                "header_injection"}
    assert parse_variants("") == (all_cats, False)
    assert parse_variants("deep") == (all_cats, True)
    assert parse_variants("1,3") == ({"xss", "ssrf"}, False)
    assert parse_variants("xss sqli") == ({"xss", "sqli"}, False)
    assert parse_variants("1,13") == ({"xss", "deserialization"}, False)
    assert parse_variants("1 3 deep") == ({"xss", "ssrf"}, True)
    assert parse_variants("xss deep") == ({"xss"}, True)
    assert parse_variants("all deep") == (all_cats, True)
    assert parse_variants("14") == ({"header_injection"}, False)
    for bad in ("0", "15", "foo", "1,15"):
        assert parse_variants(bad) is None, bad
    from recon_wizard.vuln_checks import write_findings
    d = tempfile.mkdtemp()
    nuc, vuln, out = (os.path.join(d, n) for n in ("n.txt", "v.txt", "f.txt"))
    with open(nuc, "w") as f:
        f.write("[cve-2024-1] [http] [high] https://a.example.com/x\n")
    with open(vuln, "w") as f:
        f.write("# header\n[xss] https://a.example.com/y?id=1 | reflected\n")
    lines = write_findings(out, nuc, vuln)
    assert len(lines) == 2 and lines[0].startswith("[nuclei]") and lines[1].startswith("[probe]")


def test_vuln_helpers():
    from recon_wizard.vuln_checks import (
        classify_targets, inject, in_scope, target_params, urls_with_params, write_playbook,
    )
    assert in_scope("a.example.com", "example.com")
    assert not in_scope("example.com.evil.com", "example.com")
    assert inject("https://x.com/a?b=1&c=2", "p q") == "https://x.com/a?b=p%20q&c=2"
    assert inject("https://x.com/a?b=1&c=2", "z", "c") == "https://x.com/a?b=1&c=z"
    assert inject("https://x.com/a?b=1", "z", "missing") is None
    assert inject("https://x.com/a", "x") is None
    assert inject("https://x.com/a?flag&b=2", "z", "flag") == "https://x.com/a?flag=z&b=2"
    assert target_params("https://x.com/a?utm_source=s&q=1&id=2", max_params=2) == ["q", "id"]
    assert target_params("https://x.com/a?q=1&id=2", priority={"id"}, max_params=2) == ["id", "q"]
    assert target_params("https://x.com/a", max_params=2) == []
    d = tempfile.mkdtemp()
    src = os.path.join(d, "u.txt")
    with open(src, "w") as f:
        f.write("https://a.example.com/x?id=1\nhttps://a.example.com/x?id=1\n"
                "https://a.example.com/logo.png?id=1\nhttps://evil.com/x?id=1\n"
                "https://a.example.com/plain\n")
    got = urls_with_params(src, "example.com")
    assert got == ["https://a.example.com/x?id=1"], got
    with open(src, "a") as f:
        f.write("https://a.example.com/api/order?id=7\n"
                "https://a.example.com/coupon/redeem?code=1\n"
                "https://a.example.com/upload/avatar\n"
                "https://a.example.com/t?token=rO0ABXNyABCDEF\n")
    groups = classify_targets(src, "example.com")
    assert "https://a.example.com/x?id=1" in groups["idor"]
    assert "https://a.example.com/coupon/redeem?code=1" in groups["race_condition"]
    assert "https://a.example.com/upload/avatar" in groups["upload"]
    assert "https://a.example.com/t?token=rO0ABXNyABCDEF" in groups["deserialization"]
    with open(src, "a") as f:
        f.write("https://a.example.com/view?file=1\n"
                "https://a.example.com/fetch?url=http://x\n"
                "https://a.example.com/ping?host=1\n"
                "https://a.example.com/graphql?query=x\n")
    groups = classify_targets(src, "example.com")
    assert "https://a.example.com/view?file=1" in groups["lfi"]
    assert "https://a.example.com/fetch?url=http://x" in groups["ssrf"]
    assert "https://a.example.com/ping?host=1" in groups["rce"]
    assert "https://a.example.com/graphql?query=x" in groups["graphql"]
    play = os.path.join(d, "oneliners.txt")
    write_playbook(play, got, "example.com")
    text = open(play, encoding="utf-8").read()
    assert "sqlmap -m vuln_urls.txt" in text and "0xPugal/One-Liners" in text


def test_payload_corpus():
    from recon_wizard.payload_corpus import load, sample, stats
    st = stats()
    assert st["xss"] > 100 and st["redirect"] > 50 and st["lfi"] > 50, st
    assert any("script" in p.lower() or "alert" in p.lower() for p in load("xss")[:20])
    assert any("passwd" in p for p in load("lfi"))
    assert any("google.com" in p for p in load("redirect"))
    assert len(sample("xss", "https://a/x?q=1", 10)) == 10
    assert sample("xss", "https://a/x?q=1", 10) == sample("xss", "https://a/x?q=1", 10)
    assert sample("xss", "https://a/x?q=1", 10) != sample("xss", "https://b/y?q=2", 10)


def test_penlist_optional_corpus():
    from recon_wizard import payload_corpus as pc
    d = tempfile.mkdtemp()
    xss_dir = os.path.join(d, "05_Cross_Site_Scripting(XSS)_Vulnerability_Material")
    os.makedirs(xss_dir)
    with open(os.path.join(xss_dir, "XSS-Payload-Level-1.txt"), "w") as f:
        f.write("<script>alert(1)</script>\n<script>alert(2)</script>\n")
    old = os.environ.get("RECONWIZARD_PENLIST_DIR")
    os.environ["RECONWIZARD_PENLIST_DIR"] = d
    try:
        pc._CACHE.pop("penlist:xss_pen", None)
        assert pc.load_penlist("xss_pen") == ("<script>alert(1)</script>",
                                              "<script>alert(2)</script>")
        assert len(pc.sample_penlist("xss_pen", "k", 5)) == 2
        assert pc.stats_penlist()["xss_pen"] == 2
        assert pc.load_penlist("nope") == ()
    finally:
        if old is None:
            os.environ.pop("RECONWIZARD_PENLIST_DIR", None)
        else:
            os.environ["RECONWIZARD_PENLIST_DIR"] = old
        pc._CACHE.pop("penlist:xss_pen", None)


def test_vuln_probes_end_to_end():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib.parse import parse_qs, urlsplit
    from recon_wizard.vuln_checks import check_url

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            parts = urlsplit(self.path)
            q = parse_qs(parts.query, keep_blank_values=True)
            status, headers, body = 200, {}, b"ok"
            if parts.path == "/redir" and "next" in q:
                status, headers = 302, {"Location": q["next"][0]}
            elif parts.path == "/oauth" and "redirect_uri" in q:
                status, headers = 302, {"Location": q["redirect_uri"][0]}
            elif parts.path == "/reflect":
                from urllib.parse import unquote
                body = unquote(self.path).encode()
            elif parts.path == "/html":
                from urllib.parse import unquote
                body = unquote(self.path).encode()
            elif parts.path == "/sqli":
                values = " ".join(v for vals in q.values() for v in vals)
                if "'" in values or '"' in values:
                    body = b"You have an error in your SQL syntax"
            elif parts.path == "/ssti":
                if "1337*7" in q.get("q", [""])[0]:
                    body = b"9359"
                elif "1338*7" in q.get("q", [""])[0]:
                    body = b"9366"
            elif parts.path == "/lfi" and "etc/passwd" in q.get("file", [""])[0]:
                body = b"root:x:0:0:root:/root:/bin/bash"
            elif parts.path == "/crlf" and "X-Rw-Canary" in q.get("a", [""])[0]:
                headers["X-Rw-Canary"] = "1"
            elif parts.path == "/host" and self.headers.get("X-Forwarded-Host"):
                body = ('<a href="https://%s/x">x</a>'
                        % self.headers["X-Forwarded-Host"]).encode()
            if parts.path == "/cors" and self.headers.get("Origin"):
                headers["Access-Control-Allow-Origin"] = self.headers["Origin"]
                headers["Access-Control-Allow-Credentials"] = "true"
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % srv.server_port
    try:
        cats = lambda url: {c for c, _ in check_url(url)}
        assert "open_redirect" in cats(base + "/redir?next=x")
        assert "xss" in cats(base + "/reflect?q=x")
        assert "html_injection" in cats(base + "/html?q=x")
        assert "cors" in cats(base + "/cors?q=x")
        assert "sqli" in cats(base + "/sqli?q=x")
        assert "ssti" in cats(base + "/ssti?q=x")
        assert "lfi" in cats(base + "/lfi?file=x")
        assert "oauth" in cats(base + "/oauth?redirect_uri=x")
        assert "deserialization" in cats(base + "/serial?token=rO0ABXNyABCDEF")
        assert "crlf" in cats(base + "/crlf?a=x")
        assert "header_injection" in cats(base + "/host?x=1")
        assert cats(base + "/plain?q=x") == set()
        assert check_url(base + "/plain?q=x", {"xss"}) == []
        assert check_url(base + "/plain?q=x", {"cors"}, deep=True) == []
    finally:
        srv.shutdown()


def test_url_noise_filter():
    from recon_wizard.classifier import filter_app_urls
    d = tempfile.mkdtemp()
    src, extra, out = (os.path.join(d, n) for n in ("u.txt", "e.txt", "t.txt"))
    with open(src, "w") as f:
        f.write("https://a.example.com/app?id=1\n"
                "https://a.example.com/static/js/app.js?v=2\n"
                "https://a.example.com/cdn-cgi/challenge-platform/x\n"
                "https://a.example.com/app?id=1&id=2\n"
                "https://a.example.com/logo.png?id=1\n"
                "https://evil.com/x?id=1\n")
    with open(extra, "w") as f:
        f.write("https://a.example.com/api/v1/users\n"
                "https://a.example.com/app?id=1\n")
    assert filter_app_urls(src, out, "example.com", extra_files=[extra]) == 2
    lines = open(out, encoding="utf-8").read().splitlines()
    assert "https://a.example.com/app?id=1" in lines
    assert "https://a.example.com/api/v1/users" in lines
    assert filter_app_urls(src, out, "example.com", exclude="api") == 1
    assert filter_app_urls(src, out, "example.com", live_hosts={"a.example.com"}) == 1
    assert filter_app_urls(src, out, "example.com", live_hosts={"dead.example.com"}) == 0
    assert filter_app_urls(os.path.join(d, "missing.txt"), out) == 0


def test_js_analyzer_resume():
    from unittest.mock import patch
    import recon_wizard.js_analyzer as ja
    d = tempfile.mkdtemp()
    secret, eps = os.path.join(d, "s.txt"), os.path.join(d, "e.txt")
    body = b'var k="AKIAABCDEFGHIJKLMNOP"; fetch("/api/v1/users")'
    urls = ["https://x/1.js", "https://x/2.js"]
    with patch.object(ja, "_fetch", return_value=body):
        first = ja.analyze(urls, secret, eps, 2)
        assert first["unique"] == 1
        assert open(eps, encoding="utf-8").read().strip() == "https://x/api/v1/users"
        second = ja.analyze(urls, secret, eps, 2, resume=True)
    assert second["unique"] == 0  # checkpoint skipped completed URLs


def test_write_findings_confidence():
    from recon_wizard.vuln_checks import write_findings
    d = tempfile.mkdtemp()
    vuln, out = os.path.join(d, "v.txt"), os.path.join(d, "f.txt")
    with open(vuln, "w") as f:
        f.write("[xss] https://a.example.com/y?q=1 | reflected\n"
                "[oauth] https://a.example.com/o | info: state parameter missing\n"
                "[deserialization] https://a.example.com/t | info: java serialized value\n")
    lines = write_findings(out, None, vuln)
    assert lines[0].startswith("[probe] [VERIFY] [xss]")
    assert lines[1].startswith("[probe] [INFO]")
    assert lines[2].startswith("[probe] [INFO]")


def test_probe_rate_pacing():
    from recon_wizard.vuln_checks import configure_rate
    configure_rate(0)
    configure_rate(10)
    configure_rate(None)
    configure_rate(0)


if __name__ == "__main__":
    for n, fn in list(globals().items()):
        if n.startswith("test_"):
            fn()
            print("ok", n)
