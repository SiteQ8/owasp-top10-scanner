# Contributing

Reports of false findings are the most useful thing you can send: say what the script reported, what the server really does, and the versions of Python and nmap. Leave out the name and the address of the server.

## Set up

```bash
git clone https://github.com/SiteQ8/owasp-top10-scanner.git
cd owasp-top10-scanner
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest
```

## Add or change a check

1. Each category has its own method in `owasp_scanner.py`, such as `_scan_security_misconfiguration`. A finding is a dictionary with a category, a title, a severity and a description.
2. A check must not change or delete anything on the server.
3. Try it on a practice application you run yourself, such as DVWA or WebGoat, once where the flaw is present and once where it is not.
4. Add a test in `test_scanner.py` that needs no target.
5. Update the table in the README when what is sent or reported changes.

Lines are 127 characters long at most. By contributing you agree that your work is under the MIT licence.
