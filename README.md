# <img src="about/mark.svg" width="36" height="36" alt="" align="center"> OWASP Top 10 Scanner

<!-- film -->
![Ten seconds of OWASP Top 10 Scanner: one command scans an invented booking site, then the findings are read from the end back to the total of 18](about/flow.gif)

A quick look for the best-known web flaws: it tests five of the ten on the OWASP list and names the five that need you.

**[How it works](https://github.3li.info/owasp-top10-scanner/)** | [بالعربية](#بالعربية)
<!-- /film -->

It starts the way a tester does: nmap finds the open ports, then a few requests go to each web port. It prints what it finds and can save it to a JSON file.

**Use it only on systems you own or have written permission to test.** It sends attack strings and runs the vulnerability scripts of nmap, and a weak server can go down because of them. To see what it does, point it at a practice application on your own machine, such as OWASP Juice Shop or DVWA.

## Run it

It needs Python 3.8 or later, and [nmap](https://nmap.org/download.html).

```bash
git clone https://github.com/SiteQ8/owasp-top10-scanner.git
cd owasp-top10-scanner
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
sudo .venv/bin/python owasp_scanner.py -t 192.168.1.10 -p 80,443,8080 -o report.json
```

Put the address of your own server in place of `192.168.1.10`. The scan nmap is asked for needs root: without `sudo` nmap refuses it, and the script says that no ports are open.

To have it as a command as well, run `.venv/bin/pip install .` and then `sudo .venv/bin/owasp-scanner`.

| Option | What it is |
|---|---|
| `-t` | One address or host name. A range is not accepted |
| `-p` | The ports, such as `80,443` or `1-65535`. Without it, the first 1000 |
| `-o` | The JSON file to save the report in |

nmap runs in three steps, and each is stopped if it takes longer than five minutes, or ten for the vulnerability scripts.

## What it tests

| Category | What it sends to each web port | What it reports |
|---|---|---|
| A01 Broken Access Control | A request for `/admin`, `/administrator`, `/login`, `/dashboard`, `/config`, `/backup`, `/.env` and `/robots.txt` | Each one that answers 200 |
| A01 Broken Access Control, server-side request forgery | Four internal addresses in six parameters | The answer holds `root:` or `mysql`, and the home page does not |
| A02 Security Misconfiguration | One request for the home page | Each of five security headers that is missing, and a `Server` header that gives the version |
| A03 Software Supply Chain Failures | Nothing, it reads the result of nmap | Every ssh, ftp, telnet and http service, so that you check its version |
| A04 Cryptographic Failures | One TLS connection to 443 and 8443 | Port 80 is open, or the cipher the server chose is RC4 or DES |
| A05 Injection | A quotation mark and an empty `UNION` in six parameters, and two script tags in one | The page shows a database error that it does not show otherwise, or gives the tag back as it was sent |

A port that speaks TLS is asked over HTTPS, and its certificate is not checked.

The other five are not tested: A06 Insecure Design, A07 Authentication Failures, A08 Software or Data Integrity Failures, A09 Security Logging and Alerting Failures and A10 Mishandling of Exceptional Conditions. They depend on how the application was designed and is run, so they need a person who knows it.

The numbers are those of the [2025 edition](https://top10.owasp.org/2025/). It counts request forgery under broken access control, and outdated components under the software supply chain. In a report made before this change, A02 meant cryptographic failures, A03 injection, A05 misconfiguration, A06 outdated components and A10 request forgery.

## The report

One finding in the JSON file, with made-up values:

```json
{
  "category": "A02",
  "title": "Missing Security Header: Content-Security-Policy",
  "severity": "Medium",
  "url": "http://192.168.1.10:80",
  "port": 80,
  "description": "Missing CSP header"
}
```

The file also holds the text of the three nmap runs and a summary that counts the findings by severity. What the nmap scripts find stays in that text and is not counted as a finding, so read it too. `python demo.py` prints a whole report of this shape without scanning anything.

## Read the findings with care

- A path that answers 200 is reported even when it is meant for everyone, such as `/robots.txt` or a sign-in page.
- `X-XSS-Protection` is one of the five headers, and the browsers of today ignore it. A site without it is not weaker.
- The A03 lines are a reminder, not a result. The script does not compare versions with a list of known flaws.
- Finding nothing does not mean that nothing is there. Test by hand before you say either.

## Work on it

```bash
.venv/bin/pip install pytest
.venv/bin/python -m pytest
```

The tests need no target. [CONTRIBUTING.md](CONTRIBUTING.md) says how to add a check, and [SECURITY.md](SECURITY.md) how to report a flaw in the script itself.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 9 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), takes from here how each of the six checks is made and what in the answer gives the flaw away. Chapter 20 takes what needs a person, and the findings that are not flaws. The books number the categories as the 2021 edition did.

OWASP Top 10 Scanner is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
نظرة سريعة على أشهر ثغرات الويب في موقعك، يختبر خمسا من عشر في قائمة OWASP ويسمي لك الخمس التي تحتاج إليك.

**[شرحها](https://github.3li.info/owasp-top10-scanner/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في الفصل التاسع من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) كيف يجرى كل اختبار من الستة وما يدل في رد الخادم على الثغرة، ولماذا تحتاج بقية الفئات إلى من يعرف التطبيق، وفي الفصل الثامن ملاحظات يكتبها الفحص وليست ثغرات ليتدرب القارئ على فرزها.

&rlm;OWASP Top 10 Scanner من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
