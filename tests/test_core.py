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
    from recon_wizard.state import State
    path = os.path.join(tempfile.mkdtemp(), "state.json")
    s = State(path)
    s.done("httpx")
    assert State(path, resume=True).skip("httpx")
    assert not State(path, resume=False).skip("httpx")
    assert not State(path, resume=True).skip("uro")


def test_parse_steps():
    from recon_wizard.menu import parse_steps
    assert parse_steps("1 2 3") == {1, 2, 3} and parse_steps("1,3,5") == {1, 3, 5}
    assert parse_steps("2-4") == {2, 3, 4} and parse_steps("") == {1, 2, 3, 4, 5}
    assert parse_steps("all") == {1, 2, 3, 4, 5} and parse_steps("6") == {6}
    for bad in ("0", "7", "a b", "4-2", "1;2", "12"):
        assert parse_steps(bad) is None, bad


if __name__ == "__main__":
    for n, fn in list(globals().items()):
        if n.startswith("test_"):
            fn()
            print("ok", n)
