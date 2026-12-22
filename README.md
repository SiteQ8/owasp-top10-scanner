<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="OWASP Top 10 Scanner">
  </picture>
</p>
<!-- /logo -->

# OWASP Top 10 Scanner

A Python script that looks at one web server the way a tester starts: nmap finds the open ports, then a few requests test the web ports against six of the ten categories OWASP published in 2021. It prints what it finds and can save it to a JSON file.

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
| A02 Cryptographic Failures | One TLS connection to 443 and 8443 | Port 80 is open, or the cipher the server chose is RC4 or DES |
| A03 Injection | A quotation mark and an empty `UNION` in six parameters, and two script tags in one | The page shows a database error that it does not show otherwise, or gives the tag back as it was sent |
| A05 Security Misconfiguration | One request for the home page | Each of five security headers that is missing, and a `Server` header that gives the version |
| A06 Vulnerable and Outdated Components | Nothing, it reads the result of nmap | Every ssh, ftp, telnet and http service, so that you check its version |
| A10 Server-Side Request Forgery | Four internal addresses in six parameters | The answer holds `root:` or `mysql`, and the home page does not |

A port that speaks TLS is asked over HTTPS, and its certificate is not checked.

The other four are not tested: A04 Insecure Design, A07 Identification and Authentication Failures, A08 Software and Data Integrity Failures and A09 Security Logging and Monitoring Failures. They depend on how the application was designed and is run, so they need a person who knows it.

The numbers are those of the 2021 edition. OWASP has since published the 2025 edition, in another order.

## The report

One finding in the JSON file, with made-up values:

```json
{
  "category": "A05",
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
- The A06 lines are a reminder, not a result. The script does not compare versions with a list of known flaws.
- Finding nothing does not mean that nothing is there. Test by hand before you say either.

## Work on it

```bash
.venv/bin/pip install pytest
.venv/bin/python -m pytest
```

The tests need no target. [CONTRIBUTING.md](CONTRIBUTING.md) says how to add a check, and [SECURITY.md](SECURITY.md) how to report a flaw in the script itself.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

OWASP Top 10 Scanner is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The checks carry the numbers of the 2021 list. Moving them to the order of the 2025 edition shows what to revise where the book explains the ten. It adds:

- How each of the six categories is tested, and what in the answer gives the flaw away (chapter 9, Application Security and Open Banking)
- The four categories the tool does not test, and why they need someone who knows the application (chapter 20, Offensive Security and Assurance)
- Findings a scanner raises that are not flaws, for readers to practise telling them apart (chapter 20, Offensive Security and Assurance)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

برنامج بلغة بايثون يبدأ بمنافذ خادم الويب ثم يبحث فيه عن ثغرات ست فئات من العشر التي نشرتها OWASP عام 2021، ويحفظ ما وجده في ملف.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

فحوص الأداة تحمل أرقام قائمة OWASP لعام 2021، ونقلها إلى ترتيب نسخة 2025 يبين ما يحتاج إلى تعديل في شرح الكتاب للفئات العشر.

- ملاحظات يكتبها الفحص وليست ثغرات، ليتدرب القارئ على فرزها (الفصل 8، أمن الأنظمة ونقاط النهاية)
- كيف تختبر كل فئة من الست، وما يدل في رد الخادم على وجود الثغرة (الفصل 9، أمن التطبيقات والتطوير الآمن)
- أربع فئات لا تختبرها الأداة، ولماذا تحتاج إلى من يعرف التطبيق (الفصل 9، أمن التطبيقات والتطوير الآمن)

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
