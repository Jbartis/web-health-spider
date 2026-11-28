#!/usr/bin/env python3
"""A local-only asynchronous website health auditor."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import socket
import sys
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urldefrag, urljoin, urlsplit, urlunsplit

import aiohttp
from bs4 import BeautifulSoup
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

SLOW_THRESHOLD_SECONDS = 1.5
CRITICAL_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
)
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


@dataclass
class PageResult:
    url: str
    status: int | None
    ttfb_seconds: float | None
    error: str | None = None
    title_present: bool | None = None
    description_present: bool | None = None
    h1_present: bool | None = None
    missing_headers: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)


@dataclass
class LinkIssue:
    url: str
    source: str
    status: int | None
    error: str


@dataclass
class SiteFileResult:
    url: str
    status: int | None
    exists: bool
    error: str | None = None


@dataclass
class AuditReport:
    start_url: str
    max_depth: int
    pages: list[PageResult]
    broken_links: list[LinkIssue]
    site_files: list[SiteFileResult]
    external_links_skipped: list[dict[str, str]]


class ScopeError(ValueError):
    """Raised when a requested URL is outside the permitted local scope."""


def canonical_url(url: str) -> str:
    without_fragment, _ = urldefrag(url)
    parts = urlsplit(without_fragment)
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, ""))


def validate_local_url(url: str) -> str:
    """Accept only loopback URLs, preventing requests to remote or private hosts."""
    parts = urlsplit(url)
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise ScopeError("Only absolute HTTP(S) URLs on localhost are allowed.")
    if parts.username is not None or parts.password is not None:
        raise ScopeError("URLs containing credentials are not allowed.")
    host = parts.hostname.lower().rstrip(".")
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ScopeError("Only localhost and loopback IP addresses are allowed.")
        except ValueError as exc:
            raise ScopeError("Only localhost and loopback IP addresses are allowed.") from exc
    return canonical_url(url)


def in_origin(url: str, origin: tuple[str, str, int | None]) -> bool:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        return False
    default_port = 443 if scheme == "https" else 80
    return (scheme, host, port or default_port) == origin


def origin_for(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    return (
        parts.scheme.lower(),
        (parts.hostname or "").lower().rstrip("."),
        parts.port or (443 if parts.scheme.lower() == "https" else 80),
    )


def classify_error(exc: BaseException) -> str:
    if isinstance(exc, asyncio.TimeoutError):
        return "Request timed out"
    if isinstance(exc, aiohttp.ClientConnectorCertificateError) or isinstance(
        exc, aiohttp.ClientSSLError
    ):
        return "TLS/SSL error"
    if isinstance(exc, aiohttp.ClientConnectorError):
        os_error = exc.os_error
        if isinstance(os_error, socket.gaierror):
            return "DNS resolution failed"
        return f"Connection failed: {os_error}"
    if isinstance(exc, aiohttp.InvalidURL):
        return "Invalid URL"
    return f"{type(exc).__name__}: {exc}"


async def fetch(
    session: aiohttp.ClientSession,
    url: str,
) -> tuple[
    int | None,
    float | None,
    str | None,
    aiohttp.typedefs.LooseHeaders | None,
    str,
    bytes,
]:
    """Fetch a URL while validating every redirect before following it."""
    current = validate_local_url(url)
    for redirect_count in range(MAX_REDIRECTS + 1):
        started = time.perf_counter()
        try:
            async with session.get(current, allow_redirects=False) as response:
                ttfb = time.perf_counter() - started
                if response.status in REDIRECT_STATUSES and response.headers.get("Location"):
                    if redirect_count == MAX_REDIRECTS:
                        return (
                            response.status, ttfb, "Too many redirects", response.headers, current, b""
                        )
                    redirected = canonical_url(urljoin(current, response.headers["Location"]))
                    try:
                        current = validate_local_url(redirected)
                    except ScopeError:
                        return (
                            response.status,
                            ttfb,
                            "Redirect points outside localhost scope; not followed",
                            response.headers,
                            current,
                            b"",
                        )
                    continue
                body = await response.content.read(MAX_RESPONSE_BYTES + 1)
                return response.status, ttfb, None, response.headers, current, body
        except (aiohttp.ClientError, asyncio.TimeoutError, ScopeError) as exc:
            return None, None, classify_error(exc), None, current, b""
    return None, None, "Too many redirects", None, current, b""


def analyze_html(url: str, body: bytes, content_type: str) -> tuple[bool, bool, bool, list[str]]:
    soup = BeautifulSoup(body, "html.parser")
    title_present = bool(soup.title and soup.title.get_text(strip=True))
    description_present = any(
        (meta.get("name") or "").strip().lower() == "description"
        and bool((meta.get("content") or "").strip())
        for meta in soup.find_all("meta")
    )
    h1_present = any(bool(tag.get_text(strip=True)) for tag in soup.find_all("h1"))
    links: list[str] = []
    if "html" in content_type.lower():
        for anchor in soup.find_all("a", href=True):
            candidate = urljoin(url, str(anchor["href"]).strip())
            candidate = canonical_url(candidate)
            if urlsplit(candidate).scheme.lower() in {"http", "https"}:
                links.append(candidate)
    return title_present, description_present, h1_present, links


async def check_page(
    session: aiohttp.ClientSession,
    url: str,
) -> tuple[PageResult, bytes]:
    status, ttfb, error, headers, final_url, body = await fetch(session, url)
    if error or status is None:
        return PageResult(url=url, status=status, ttfb_seconds=ttfb, error=error), b""

    content_type = headers.get("Content-Type", "") if headers else ""
    title = description = h1 = None
    links: list[str] = []
    if "html" in content_type.lower() and body:
        title, description, h1, links = analyze_html(final_url, body, content_type)

    missing_headers = [
        header for header in CRITICAL_HEADERS if not (headers and headers.get(header))
    ]
    return (
        PageResult(
            url=url,
            status=status,
            ttfb_seconds=ttfb,
            title_present=title,
            description_present=description,
            h1_present=h1,
            missing_headers=missing_headers,
            links=links,
        ),
        body,
    )


async def audit_site(
    start_url: str,
    max_depth: int,
    concurrency: int,
    timeout_seconds: float,
    console: Console,
) -> AuditReport:
    start_url = validate_local_url(start_url)
    origin = origin_for(start_url)
    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    connector = aiohttp.TCPConnector(limit=concurrency, ssl=True)
    headers = {"User-Agent": "web-health-spider/1.0 (local site health audit)"}
    pages: list[PageResult] = []
    broken: list[LinkIssue] = []
    skipped: list[dict[str, str]] = []
    visited: set[str] = set()
    pending: deque[tuple[str, str, int]] = deque([(start_url, start_url, 0)])

    async with aiohttp.ClientSession(timeout=timeout, connector=connector, headers=headers) as session:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task_id = progress.add_task("Crawling localhost pages", total=None)
            while pending:
                batch: list[tuple[str, str, int]] = []
                while pending and len(batch) < concurrency:
                    item = pending.popleft()
                    if item[0] not in visited:
                        visited.add(item[0])
                        batch.append(item)
                if not batch:
                    continue
                results = await asyncio.gather(
                    *(check_page(session, item[0]) for item in batch),
                    return_exceptions=True,
                )
                for item, result in zip(batch, results):
                    requested_url, source, depth = item
                    if isinstance(result, BaseException):
                        page = PageResult(
                            url=requested_url, status=None, ttfb_seconds=None,
                            error=classify_error(result),
                        )
                    else:
                        page, _ = result
                    pages.append(page)
                    if page.status is None or page.status >= 400 or page.error:
                        broken.append(
                            LinkIssue(
                                url=requested_url,
                                source=source,
                                status=page.status,
                                error=page.error or f"HTTP {page.status}",
                            )
                        )
                    if page.links and depth < max_depth:
                        for link in page.links:
                            if in_origin(link, origin):
                                if link not in visited:
                                    pending.append((link, requested_url, depth + 1))
                            elif link not in {entry["url"] for entry in skipped}:
                                skipped.append(
                                    {
                                        "url": link,
                                        "source": requested_url,
                                        "reason": "External or different-origin URL; not requested",
                                    }
                                )
                    progress.update(task_id, advance=1, total=len(pages) + len(pending))
            progress.update(task_id, description=f"Crawled {len(pages)} page(s)", total=len(pages))

        site_files: list[SiteFileResult] = []
        for filename in ("robots.txt", "sitemap.xml"):
            file_url = urljoin(start_url, filename)
            if not in_origin(file_url, origin):
                continue
            status, _, error, _, _, _ = await fetch(session, file_url)
            site_files.append(
                SiteFileResult(
                    url=file_url,
                    status=status,
                    exists=status is not None and 200 <= status < 400 and error is None,
                    error=error or (f"HTTP {status}" if status is not None and status >= 400 else None),
                )
            )

    return AuditReport(
        start_url=start_url,
        max_depth=max_depth,
        pages=pages,
        broken_links=broken,
        site_files=site_files,
        external_links_skipped=skipped,
    )


def render_report(report: AuditReport, console: Console) -> None:
    console.print("\n[bold cyan]Web Health Spider — Local Audit[/bold cyan]")
    console.print(f"Target: [underline]{report.start_url}[/underline]")
    console.print(
        f"Pages checked: {len(report.pages)}  |  Broken pages/links: {len(report.broken_links)}"
        f"  |  External links skipped: {len(report.external_links_skipped)}"
    )

    page_table = Table(title="Page health")
    page_table.add_column("URL", overflow="fold", max_width=55)
    page_table.add_column("HTTP", justify="center")
    page_table.add_column("TTFB", justify="right")
    page_table.add_column("SEO", overflow="fold")
    page_table.add_column("Security headers", overflow="fold")
    for page in report.pages:
        status_text = str(page.status) if page.status is not None else "ERR"
        status_style = "green" if page.status and page.status < 400 else "red"
        ttfb = f"{page.ttfb_seconds:.2f}s" if page.ttfb_seconds is not None else "—"
        seo_issues = []
        for label, present in (
            ("title", page.title_present),
            ("description", page.description_present),
            ("h1", page.h1_present),
        ):
            if present is False:
                seo_issues.append(f"no {label}")
        if page.error:
            seo_issues.append(page.error)
        seo_text = ", ".join(seo_issues) if seo_issues else "OK"
        if page.ttfb_seconds is not None and page.ttfb_seconds > SLOW_THRESHOLD_SECONDS:
            seo_text += " [slow]"
        headers_text = ", ".join(page.missing_headers) if page.missing_headers else "OK"
        page_table.add_row(
            page.url,
            f"[{status_style}]{status_text}[/{status_style}]",
            ttfb,
            seo_text,
            headers_text,
        )
    console.print(page_table)

    issues_table = Table(title="Broken links")
    issues_table.add_column("URL", overflow="fold", max_width=55)
    issues_table.add_column("Source page", overflow="fold", max_width=45)
    issues_table.add_column("Issue", overflow="fold")
    if report.broken_links:
        for issue in report.broken_links:
            issues_table.add_row(
                issue.url,
                issue.source,
                f"HTTP {issue.status}" if issue.status is not None else issue.error,
            )
    else:
        issues_table.add_row("—", "—", "No broken pages found")
    console.print(issues_table)

    files_table = Table(title="Site discovery files")
    files_table.add_column("File")
    files_table.add_column("Result")
    for item in report.site_files:
        files_table.add_row(
            item.url,
            "[green]Found[/green]" if item.exists else f"[yellow]Missing[/yellow] {item.error or ''}",
        )
    console.print(files_table)


def markdown_report(report: AuditReport) -> str:
    lines = [
        "# Web Health Spider — Local Audit",
        "",
        f"- **Target:** {report.start_url}",
        f"- **Maximum depth:** {report.max_depth}",
        f"- **Pages checked:** {len(report.pages)}",
        f"- **Broken pages/links:** {len(report.broken_links)}",
        "",
        "## Pages",
        "",
        "| URL | HTTP | TTFB | SEO findings | Missing security headers |",
        "|---|---:|---:|---|---|",
    ]
    for page in report.pages:
        seo = [
            label
            for label, present in (
                ("title", page.title_present),
                ("description", page.description_present),
                ("h1", page.h1_present),
            )
            if present is False
        ]
        if page.error:
            seo.append(page.error)
        if page.ttfb_seconds is not None and page.ttfb_seconds > SLOW_THRESHOLD_SECONDS:
            seo.append("slow (>1.5s)")
        ttfb = f"{page.ttfb_seconds:.3f}s" if page.ttfb_seconds is not None else "N/A"
        lines.append(
            f"| {page.url} | {page.status if page.status is not None else 'ERR'} | {ttfb} "
            f"| {', '.join(seo) or 'OK'} | {', '.join(page.missing_headers) or 'None'} |"
        )
    lines.extend(["", "## Broken links", ""])
    if report.broken_links:
        lines.extend(["| URL | Source page | Issue |", "|---|---|---|"])
        for issue in report.broken_links:
            lines.append(
                f"| {issue.url} | {issue.source} | "
                f"{f'HTTP {issue.status}' if issue.status is not None else issue.error} |"
            )
    else:
        lines.append("No broken pages found.")
    lines.extend(["", "## robots.txt and sitemap.xml", ""])
    for item in report.site_files:
        result = "Found" if item.exists else f"Missing ({item.error or 'not available'})"
        lines.append(f"- **{item.url}:** {result}")
    lines.extend(["", "## External links", ""])
    lines.append("External and different-origin links were not requested.")
    if report.external_links_skipped:
        lines.extend(["", "| URL | Source page |", "|---|---|"])
        for item in report.external_links_skipped:
            lines.append(f"| {item['url']} | {item['source']} |")
    return "\n".join(lines) + "\n"


def export_report(report: AuditReport, destination: Path) -> None:
    suffix = destination.suffix.lower()
    if suffix == ".json":
        destination.write_text(json.dumps(asdict(report), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    elif suffix == ".md":
        destination.write_text(markdown_report(report), encoding="utf-8")
    else:
        raise ValueError("Export path must end in .json or .md")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audit a local website for broken pages, performance, headers, and basic SEO."
    )
    parser.add_argument("url", help="Absolute URL on localhost, for example http://localhost:8000")
    parser.add_argument("--depth", type=int, default=2, help="Maximum internal crawl depth (default: 2)")
    parser.add_argument(
        "--concurrency", type=int, default=10, help="Maximum concurrent requests (default: 10)"
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--export", type=Path, help="Write the full report to a .json or .md file")
    return parser.parse_args(argv)


async def async_main(args: argparse.Namespace) -> int:
    if args.depth < 0:
        raise ValueError("--depth must be zero or greater")
    if args.concurrency < 1:
        raise ValueError("--concurrency must be at least 1")
    if args.timeout <= 0:
        raise ValueError("--timeout must be greater than zero")
    if args.export and args.export.suffix.lower() not in {".json", ".md"}:
        raise ValueError("--export path must end in .json or .md")
    console = Console()
    report = await audit_site(args.url, args.depth, args.concurrency, args.timeout, console)
    render_report(report, console)
    if args.export:
        export_report(report, args.export)
        console.print(f"\nReport saved to [bold]{args.export}[/bold]")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        return asyncio.run(async_main(args))
    except (ScopeError, ValueError) as exc:
        Console(stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 2
    except KeyboardInterrupt:
        Console(stderr=True).print("\n[yellow]Audit cancelled.[/yellow]")
        return 130
    except OSError as exc:
        Console(stderr=True).print(f"[bold red]I/O error:[/bold red] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
