"""Tests that need no target: reading the output of nmap, what the web checks send, and counting findings."""

import json
import re
import runpy
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import demo
import owasp_scanner
from owasp_scanner import OWASPTopTenScanner

NMAP_OUTPUT = """
PORT     STATE    SERVICE    VERSION
22/tcp   open     ssh        OpenSSH 9.6
80/tcp   open     http       nginx 1.24.0
3306/tcp filtered mysql
8443/tcp open     ssl/https  nginx
"""


def test_ports_come_from_the_nmap_output():
    scanner = OWASPTopTenScanner("127.0.0.1")
    scanner._parse_nmap_output(NMAP_OUTPUT)
    assert scanner.open_ports == [22, 80, 8443]
    assert scanner.web_ports == [80, 8443]
    assert scanner.services[22] == "ssh"


def web_checks(monkeypatch, nmap_output, page):
    """Runs the checks on a made-up site and returns the findings and the addresses it was asked for"""
    asked = []

    def get(url, **options):
        asked.append(url)
        text = page({k: v[0] for k, v in parse_qs(urlparse(url).query).items()})
        return SimpleNamespace(text=text, status_code=200, headers={})
    monkeypatch.setattr(owasp_scanner.requests, "get", get)
    monkeypatch.setattr(owasp_scanner.socket, "create_connection", lambda *a, **k: 1 / 0)
    scanner = OWASPTopTenScanner("192.168.1.10")
    scanner._parse_nmap_output(nmap_output)
    scanner.scan_owasp_top_10()
    return scanner.scan_results["owasp_vulnerabilities"], asked


def test_a_port_that_speaks_tls_is_asked_over_https(monkeypatch):
    ports = ["80/tcp open http", "443/tcp open https", "8443/tcp open tcpwrapped", "8888/tcp open ssl/http",
             "8080/tcp open http-proxy"]
    found, asked = web_checks(monkeypatch, "\n".join(ports), lambda values: "")
    seen = {(urlparse(u).port, urlparse(u).scheme) for u in asked}
    assert seen == {(80, "http"), (443, "https"), (8443, "https"), (8888, "https"), (8080, "http")}
    assert {urlparse(v["url"]).scheme for v in found if v["category"] == "A02" and v["port"] == 443} == {"https"}


def test_plain_http_on_443_stays_plain(monkeypatch):
    _, asked = web_checks(monkeypatch, "443/tcp open http nginx", lambda values: "")
    assert {urlparse(u).scheme for u in asked} == {"http"}


def test_words_the_page_always_holds_are_not_findings(monkeypatch):
    page = "Fedora-based, with PostgreSQL and MySQL. root: /srv"
    found, _ = web_checks(monkeypatch, "80/tcp open http", lambda values: page)
    assert [v for v in found if v["category"] in ("A05", "A01") and v["title"] != "Potential Sensitive Directory Access"] == []


def test_a_database_error_is_still_found(monkeypatch):
    def page(values):
        return "You have an error in your SQL syntax" if "'" in values.get("id", "") else "MySQL"
    found, _ = web_checks(monkeypatch, "80/tcp open http", page)
    assert {v["title"] for v in found if v["category"] == "A05"} == {"Potential SQL Injection"}


def test_findings_carry_the_numbers_of_2025(monkeypatch):
    def page(values):
        if "'" in values.get("id", ""):
            return "You have an error in your SQL syntax"
        return "root:x:0:0" if values.get("url", "").startswith("file:") else values.get("test", "")
    found, _ = web_checks(monkeypatch, "80/tcp open http", page)
    assert {v["title"].split(":")[0]: v["category"] for v in found} == {
        "Potential Sensitive Directory Access": "A01",
        "Potential SSRF Vulnerability": "A01",
        "Missing Security Header": "A02",
        "Potentially Vulnerable Service": "A03",
        "Unencrypted HTTP Traffic": "A04",
        "Potential SQL Injection": "A05",
        "Potential Cross-Site Scripting (XSS)": "A05",
    }


def test_no_sql_string_can_change_data():
    for text in OWASPTopTenScanner("127.0.0.1").sql_payloads:
        assert not re.search(r"\b(drop|delete|update|insert|alter|truncate|exec|or)\b|;", text, re.I), text


def test_the_command_finds_its_module():
    with patch("setuptools.setup") as setup:
        runpy.run_path("setup.py")
    given = setup.call_args[1]
    module = given["entry_points"]["console_scripts"][0].split("=")[1].split(":")[0]
    assert module in given["py_modules"]


def test_every_category_has_a_name():
    scanner = OWASPTopTenScanner("127.0.0.1")
    assert sorted(scanner.owasp_categories) == [f"A{n:02d}" for n in range(1, 11)]


def test_the_report_counts_by_severity(tmp_path):
    out = tmp_path / "report.json"
    scanner = OWASPTopTenScanner("127.0.0.1", "80", str(out))
    scanner.open_ports, scanner.web_ports = [22, 80], [80]
    scanner.scan_results["owasp_vulnerabilities"] = [
        {"category": "A03", "title": "a", "severity": "High", "description": "b"},
        {"category": "A05", "title": "c", "severity": "Medium", "description": "d"},
        {"category": "A05", "title": "e", "severity": "Low", "description": "f"},
    ]
    scanner.generate_report()
    summary = json.loads(out.read_text())["summary"]
    assert summary == {
        "total_vulnerabilities": 3,
        "high_severity": 1,
        "medium_severity": 1,
        "low_severity": 1,
        "open_ports": 2,
        "web_ports": 1,
    }


def test_the_sample_report_has_the_right_shape():
    assert list(demo.REPORT) == list(OWASPTopTenScanner("127.0.0.1").scan_results)
