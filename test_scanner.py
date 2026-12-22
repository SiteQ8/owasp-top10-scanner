"""Tests that need no target: reading the output of nmap, and counting findings."""

import json

import demo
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
