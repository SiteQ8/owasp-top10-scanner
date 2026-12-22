#!/usr/bin/env python3
"""Prints the commands to start with and the shape of the report. It scans nothing."""

import json

COMMANDS = [
    ("The common web ports of one server", "sudo python owasp_scanner.py -t 192.168.1.10 -p 80,443,8080,8443"),
    ("The first 1000 ports, which is the default", "sudo python owasp_scanner.py -t 192.168.1.10"),
    ("Every port, with the report saved to a file", "sudo python owasp_scanner.py -t 192.168.1.10 -p 1-65535 -o report.json"),
]

# made-up values, in the shape owasp_scanner.py writes
REPORT = {
    "target": "192.168.1.10",
    "scan_timestamp": "2025-09-26T20:50:00",
    "nmap_results": {
        "basic_scan": "(the text nmap printed)",
        "vulnerability_scan": "(the text of its scripts)",
        "http_enumeration": "(the text of its http scripts)",
    },
    "owasp_vulnerabilities": [
        {
            "category": "A05",
            "title": "Missing Security Header: Content-Security-Policy",
            "severity": "Medium",
            "url": "http://192.168.1.10:80",
            "port": 80,
            "description": "Missing CSP header",
        }
    ],
    "summary": {
        "total_vulnerabilities": 1,
        "high_severity": 0,
        "medium_severity": 1,
        "low_severity": 0,
        "open_ports": 2,
        "web_ports": 1,
    },
}


def main():
    print("Only for systems you own or have written permission to test.\n")
    for what, command in COMMANDS:
        print(f"{what}:\n  {command}\n")
    print("The report, with one finding:\n")
    print(json.dumps(REPORT, indent=2))


if __name__ == "__main__":
    main()
