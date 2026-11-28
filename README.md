# web-health-spider

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Async](https://img.shields.io/badge/I%2FO-Async-8A2BE2.svg)](#features)

An asynchronous command-line health auditor for websites running on your own machine. It crawls local pages, reports HTTP errors, response times, missing security headers, and basic SEO issues, and can export JSON or Markdown reports.

> **Safety scope:** Active requests are restricted to `localhost` and loopback IP addresses. The spider does not request external links or probe sensitive files such as `.env` or `.git/config`. Use it only on local sites you own or are authorized to test.

## Features

- Asynchronous crawling with configurable depth and concurrency.
- Broken-page reporting with the referring page and HTTP, timeout, DNS, or TLS error details.
- Per-page time-to-first-byte (TTFB), with pages slower than 1.5 seconds highlighted.
- Checks for `Strict-Transport-Security`, `Content-Security-Policy`, and `X-Frame-Options`.
- Checks for `robots.txt` and `sitemap.xml`.
- Basic SEO checks for a non-empty `<title>`, meta description, and `<h1>`.
- Live terminal progress and colorized Rich tables.
- Full JSON or Markdown report export.
- External and different-origin links are listed as skipped and never requested.

## Requirements

- Python 3.10 or newer
- A local HTTP(S) site to audit

## Installation

```bash
git clone https://github.com/your-username/web-health-spider.git
cd web-health-spider
python -m venv .venv
```

Activate the virtual environment, then install the dependencies:

```bash
# macOS/Linux
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

## Usage

```bash
python spider.py http://localhost:8000
```

Set the maximum internal crawl depth and concurrent requests:

```bash
python spider.py http://127.0.0.1:8000 --depth 3 --concurrency 5
```

Export the complete report as JSON or Markdown:

```bash
python spider.py http://localhost:8000 --export report.json
python spider.py http://localhost:8000 --depth 1 --export report.md
```

Set a per-request timeout in seconds with `--timeout` (default: 10):

```bash
python spider.py http://localhost:8000 --timeout 20
```

Only pages on the starting URL's exact origin are crawled. Links on other origins—including other local ports—are recorded as skipped, not fetched. Redirects outside the loopback scope are not followed.

## Example terminal output

```text
⠋ Crawling localhost pages 00:01

Web Health Spider — Local Audit
Target: http://localhost:8000
Pages checked: 2  |  Broken pages/links: 1  |  External links skipped: 1

                              Page health
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┓
┃ URL                              ┃ HTTP ┃ TTFB ┃ SEO            ┃ Security headers     ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━┩
│ http://localhost:8000/           │ 200  │ 0.03s│ OK             │ OK                   │
│ http://localhost:8000/about      │ 404  │ 0.02s│ HTTP 404       │                      │
└──────────────────────────────────┴──────┴──────┴────────────────┴──────────────────────┘

                                 Broken links
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┓
┃ URL                           ┃ Source page              ┃ Issue   ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━┩
│ http://localhost:8000/about   │ http://localhost:8000/   │ HTTP 404│
└───────────────────────────────┴──────────────────────────┴─────────┘
```

## License

MIT. See [LICENSE](LICENSE).
