#!/usr/bin/env python3
from __future__ import annotations

import asyncio
import datetime as dt
import html
import json
import re
import socket
import ssl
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
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table

VERSION = "3.0.0"
USER_AGENT = f"WebHealthSpider/{VERSION} (+https://github.com/Jbartis/web-health-spider)"

SLOW_TTFB_SECONDS = 1.2
LARGE_PAGE_BYTES = 2_000_000
MAX_REDIRECTS = 15
REDIRECT_STATUSES = {301, 302, 303, 307, 308}

SECURITY_HEADERS: dict[str, str] = {
    "Strict-Transport-Security": "Fuerza conexiones HTTPS (HSTS)",
    "Content-Security-Policy": "Previene XSS e inyeccion de codigo",
    "X-Frame-Options": "Evita ataques de clickjacking",
    "X-Content-Type-Options": "Bloquea MIME-sniffing",
    "Referrer-Policy": "Controla envio de cabecera Referer",
    "Permissions-Policy": "Restringe APIs del navegador",
    "Cross-Origin-Opener-Policy": "Aisla el contexto de navegacion",
}

EXPOSED_MANIFESTS: tuple[str, ...] = (
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "poetry.lock",
    "composer.json",
    "composer.lock",
    "Cargo.toml",
    "go.mod",
    "Gemfile",
    ".env",
    ".env.local",
    ".env.production",
    ".git/config",
    ".well-known/security.txt",
)

DISCOVERY_FILES: tuple[str, ...] = (
    "robots.txt",
    "sitemap.xml",
    "favicon.ico",
    "manifest.json",
    "ads.txt",
    "humans.txt",
)

TECH_SIGNATURES: dict[str, list[tuple[str, str]]] = {
    "Next.js": [("html", r"/_next/static/"), ("header:x-powered-by", r"Next\.js")],
    "React": [("html", r"data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__|_reactListening")],
    "Vue.js": [("html", r"data-v-[a-f0-9]{6,}|__VUE__")],
    "Nuxt.js": [("html", r"/_nuxt/|window\.__NUXT__")],
    "Angular": [("html", r"ng-version=|app-root")],
    "Svelte / SvelteKit": [("html", r"svelte-[a-z0-9]+|__sveltekit")],
    "Astro": [("html", r"astro-island|data-astro-cid")],
    "Tailwind CSS": [("html", r"class=\"[^\"]*(?:flex|grid|px-\d|py-\d|text-(?:sm|lg|xl)|bg-(?:slate|gray|zinc|blue)-)")],
    "Bootstrap": [("html", r"bootstrap(?:\.min)?\.(?:css|js)")],
    "WordPress": [("html", r"/wp-content/|/wp-includes/"), ("meta:generator", r"WordPress")],
    "Shopify": [("html", r"cdn\.shopify\.com|Shopify\.theme")],
    "Webflow": [("html", r"webflow\.com|wf-page")],
    "Wix": [("html", r"static\.wixstatic\.com|wix-warmup-data")],
    "Cloudflare": [("header:server", r"cloudflare"), ("header:cf-ray", r".+")],
    "Vercel": [("header:server", r"Vercel"), ("header:x-vercel-id", r".+")],
    "Netlify": [("header:server", r"Netlify"), ("header:x-nf-request-id", r".+")],
    "Nginx": [("header:server", r"nginx")],
    "Apache": [("header:server", r"Apache")],
    "LiteSpeed": [("header:server", r"LiteSpeed")],
    "Google Analytics / GTM": [("html", r"googletagmanager\.com|gtag\(|google-analytics\.com")],
    "Stripe": [("html", r"js\.stripe\.com")],
}


@dataclass
class RedirectHop:
    status: int
    url: str


@dataclass
class CookieIssue:
    page_url: str
    cookie_name: str
    missing_flags: list[str]


@dataclass
class SSLInfo:
    enabled: bool
    valid: bool = False
    issuer: str = "N/A"
    subject: str = "N/A"
    expires_at: str = "N/A"
    days_remaining: int | None = None
    protocol: str = "N/A"
    cipher: str = "N/A"
    error: str | None = None


@dataclass
class DNSInfo:
    hostname: str
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class PageResult:
    url: str
    final_url: str
    depth: int
    status: int | None
    ttfb_seconds: float | None
    total_seconds: float | None
    size_bytes: int
    content_type: str
    server_header: str = ""
    cache_control: str = ""
    redirect_chain: list[RedirectHop] = field(default_factory=list)
    error: str | None = None
    title: str = ""
    title_length: int = 0
    meta_description: str = ""
    description_length: int = 0
    meta_robots: str = ""
    h1_count: int = 0
    h1_texts: list[str] = field(default_factory=list)
    h2_count: int = 0
    canonical_url: str | None = None
    lang_attr: str | None = None
    viewport_present: bool = False
    og_tags_present: bool = False
    twitter_cards_present: bool = False
    structured_data_count: int = 0
    word_count: int = 0
    images_total: int = 0
    images_missing_alt: int = 0
    inputs_missing_label: int = 0
    empty_links_count: int = 0
    missing_headers: list[str] = field(default_factory=list)
    mixed_content_urls: list[str] = field(default_factory=list)
    cookie_issues: list[CookieIssue] = field(default_factory=list)
    internal_links: list[str] = field(default_factory=list)
    external_links: list[str] = field(default_factory=list)
    asset_urls: list[str] = field(default_factory=list)
    detected_tech: list[str] = field(default_factory=list)


@dataclass
class ResourceCheck:
    url: str
    kind: str
    source_page: str
    status: int | None
    latency_seconds: float | None
    error: str | None = None


@dataclass
class BrokenItem:
    url: str
    kind: str
    source_page: str
    status: int | None
    reason: str


@dataclass
class ExposedManifest:
    filename: str
    url: str
    status: int
    severity: str
    dependencies: list[str] = field(default_factory=list)
    preview: str = ""


@dataclass
class SiteFileStatus:
    filename: str
    url: str
    status: int | None
    exists: bool
    size_bytes: int = 0
    note: str = ""


@dataclass
class AuditReport:
    target_url: str
    started_at: str
    duration_seconds: float
    max_depth: int
    health_score: int
    grade: str
    dns_info: DNSInfo
    ssl_info: SSLInfo
    detected_stack: list[str]
    pages: list[PageResult]
    broken_items: list[BrokenItem]
    external_checks: list[ResourceCheck]
    asset_checks: list[ResourceCheck]
    site_files: list[SiteFileStatus]
    exposed_manifests: list[ExposedManifest]
    duplicate_titles: dict[str, list[str]]
    duplicate_descriptions: dict[str, list[str]]


def normalize_url(raw_url: str) -> str:
    no_frag, _ = urldefrag(raw_url.strip())
    parts = urlsplit(no_frag)
    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()
    if netloc.endswith(":80") and scheme == "http":
        netloc = netloc[:-3]
    elif netloc.endswith(":443") and scheme == "https":
        netloc = netloc[:-4]
    path = parts.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def validate_start_url(raw_url: str) -> str:
    candidate = raw_url.strip()
    if not candidate:
        raise ValueError("La URL no puede estar vacia.")
    if not candidate.startswith(("http://", "https://")):
        candidate = "https://" + candidate
    parts = urlsplit(candidate)
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"URL invalida: '{raw_url}'. Usa formato http:// o https://.")
    return normalize_url(candidate)


def is_same_site(url: str, base_host: str, include_subdomains: bool = False) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return False
    if host == base_host:
        return True
    return include_subdomains and host.endswith("." + base_host)


def format_network_error(exc: BaseException) -> str:
    if isinstance(exc, asyncio.TimeoutError):
        return "Tiempo de espera agotado (Timeout)"
    if isinstance(exc, (aiohttp.ClientConnectorCertificateError, aiohttp.ClientSSLError)):
        return f"Error certificado SSL/TLS: {exc}"
    if isinstance(exc, aiohttp.ClientConnectorError):
        if isinstance(exc.os_error, socket.gaierror):
            return "Fallo de resolucion DNS (dominio inexistente)"
        return f"Conexion rechazada o fallida: {exc.os_error}"
    if isinstance(exc, aiohttp.InvalidURL):
        return "URL mal formada"
    return f"{type(exc).__name__}: {exc}"


def inspect_dns(target_url: str) -> DNSInfo:
    hostname = (urlsplit(target_url).hostname or "").lower()
    if not hostname:
        return DNSInfo(hostname="", error="Sin nombre de host")
    ipv4_set: set[str] = set()
    ipv6_set: set[str] = set()
    try:
        infos = socket.getaddrinfo(hostname, None)
        for family, _, _, _, sockaddr in infos:
            if family == socket.AF_INET:
                ipv4_set.add(sockaddr[0])
            elif family == socket.AF_INET6:
                ipv6_set.add(sockaddr[0])
        return DNSInfo(hostname=hostname, ipv4=sorted(ipv4_set), ipv6=sorted(ipv6_set))
    except Exception as exc:
        return DNSInfo(hostname=hostname, error=format_network_error(exc))


def inspect_ssl_certificate(target_url: str, timeout: float = 8.0) -> SSLInfo:
    parts = urlsplit(target_url)
    if parts.scheme.lower() != "https":
        return SSLInfo(enabled=False, error="HTTP sin cifrado (no usa TLS/HTTPS)")

    hostname = parts.hostname or ""
    port = parts.port or 443
    context = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version() or "Desconocido"
                cipher_tuple = ssock.cipher()
                cipher_name = cipher_tuple[0] if cipher_tuple else "Desconocido"
                if not cert:
                    return SSLInfo(enabled=True, valid=False, error="Certificado vacio")

                subject_dict = dict(x[0] for x in cert.get("subject", ()))
                issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                not_after_raw = cert.get("notAfter", "")
                expires_dt = dt.datetime.strptime(
                    not_after_raw, "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=dt.timezone.utc)
                days_left = (expires_dt - dt.datetime.now(dt.timezone.utc)).days

                return SSLInfo(
                    enabled=True,
                    valid=days_left > 0,
                    issuer=issuer_dict.get("organizationName")
                    or issuer_dict.get("commonName", "Desconocido"),
                    subject=subject_dict.get("commonName", hostname),
                    expires_at=expires_dt.strftime("%Y-%m-%d"),
                    days_remaining=days_left,
                    protocol=protocol,
                    cipher=cipher_name,
                    error=None if days_left > 0 else "Certificado caducado",
                )
    except Exception as exc:
        return SSLInfo(enabled=True, valid=False, error=format_network_error(exc))


async def fetch_with_redirects(
    session: aiohttp.ClientSession,
    url: str,
    method: str = "GET",
    read_body: bool = True,
) -> tuple[
    int | None,
    float | None,
    float | None,
    str | None,
    aiohttp.typedefs.LooseHeaders | None,
    str,
    list[RedirectHop],
    bytes,
]:
    current = url
    hops: list[RedirectHop] = []
    seen_in_chain: set[str] = {current}
    overall_start = time.perf_counter()

    for _ in range(MAX_REDIRECTS + 1):
        req_start = time.perf_counter()
        try:
            async with session.request(method, current, allow_redirects=False) as resp:
                ttfb = time.perf_counter() - req_start
                if resp.status in REDIRECT_STATUSES and resp.headers.get("Location"):
                    hops.append(RedirectHop(status=resp.status, url=current))
                    next_url = normalize_url(urljoin(current, resp.headers["Location"]))
                    if urlsplit(next_url).scheme.lower() not in {"http", "https"}:
                        total = time.perf_counter() - overall_start
                        return (
                            resp.status,
                            ttfb,
                            total,
                            f"Esquema de redireccion no soportado: {next_url}",
                            resp.headers,
                            current,
                            hops,
                            b"",
                        )
                    if next_url in seen_in_chain:
                        total = time.perf_counter() - overall_start
                        return (
                            resp.status,
                            ttfb,
                            total,
                            "Bucle infinito de redirecciones detectado",
                            resp.headers,
                            current,
                            hops,
                            b"",
                        )
                    seen_in_chain.add(next_url)
                    current = next_url
                    continue

                body = await resp.read() if (read_body and method == "GET") else b""
                total = time.perf_counter() - overall_start
                return resp.status, ttfb, total, None, resp.headers, current, hops, body
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            return None, None, None, format_network_error(exc), None, current, hops, b""

    total = time.perf_counter() - overall_start
    return None, None, total, f"Superado maximo de {MAX_REDIRECTS} redirecciones", None, current, hops, b""


def detect_technologies(html_text: str, headers: aiohttp.typedefs.LooseHeaders | None) -> list[str]:
    found: set[str] = set()
    header_map = {k.lower(): v for k, v in (headers.items() if headers else ())}

    meta_generators = re.findall(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
        html_text,
        re.IGNORECASE,
    )

    for tech, rules in TECH_SIGNATURES.items():
        for target, pattern in rules:
            if target == "html" and re.search(pattern, html_text, re.IGNORECASE):
                found.add(tech)
                break
            if target.startswith("header:"):
                h_val = header_map.get(target.split(":", 1)[1], "")
                if h_val and re.search(pattern, h_val, re.IGNORECASE):
                    found.add(tech)
                    break
            if target == "meta:generator" and any(
                re.search(pattern, g, re.IGNORECASE) for g in meta_generators
            ):
                found.add(tech)
                break
    return sorted(found)


def parse_cookies(
    page_url: str, headers: aiohttp.typedefs.LooseHeaders | None
) -> list[CookieIssue]:
    if not headers:
        return []
    issues: list[CookieIssue] = []
    seen_names: set[str] = set()
    is_https = urlsplit(page_url).scheme == "https"

    for raw in headers.getall("Set-Cookie", []):
        segments = [seg.strip() for seg in raw.split(";") if seg.strip()]
        if not segments:
            continue
        name = segments[0].split("=", 1)[0].strip()
        if not name or name in seen_names:
            continue
        seen_names.add(name)
        flags_lower = {seg.lower().split("=", 1)[0] for seg in segments[1:]}
        missing: list[str] = []
        if is_https and "secure" not in flags_lower:
            missing.append("Secure")
        if "httponly" not in flags_lower:
            missing.append("HttpOnly")
        if "samesite" not in flags_lower:
            missing.append("SameSite")
        if missing:
            issues.append(CookieIssue(page_url=page_url, cookie_name=name, missing_flags=missing))
    return issues


def parse_html_document(
    page_url: str,
    body: bytes,
    base_host: str,
    include_subdomains: bool,
) -> dict[str, Any]:
    text = body.decode("utf-8", errors="replace")
    soup = BeautifulSoup(text, "html.parser")

    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    meta_desc = ""
    meta_robots = ""
    viewport_present = False
    og_present = False
    twitter_present = False

    for meta in soup.find_all("meta"):
        m_name = (meta.get("name") or "").strip().lower()
        m_prop = (meta.get("property") or "").strip().lower()
        m_content = (meta.get("content") or "").strip()
        if m_name == "description" and m_content:
            meta_desc = m_content
        elif m_name == "robots" and m_content:
            meta_robots = m_content
        elif m_name == "viewport" and m_content:
            viewport_present = True
        elif m_prop.startswith("og:") and m_content:
            og_present = True
        elif m_name.startswith("twitter:") and m_content:
            twitter_present = True

    h1_texts = [h.get_text(" ", strip=True) for h in soup.find_all("h1") if h.get_text(" ", strip=True)]
    h2_count = sum(1 for h in soup.find_all("h2") if h.get_text(" ", strip=True))
    structured_data_count = len(soup.find_all("script", type="application/ld+json"))

    canonical_tag = soup.find("link", rel=lambda v: v and "canonical" in v)
    canonical_href = (
        urljoin(page_url, str(canonical_tag["href"]).strip())
        if canonical_tag and canonical_tag.get("href")
        else None
    )

    html_tag = soup.find("html")
    lang_attr = str(html_tag.get("lang")).strip() if html_tag and html_tag.get("lang") else None

    images = soup.find_all("img")
    images_missing_alt = sum(
        1 for img in images if img.get("alt") is None or not str(img.get("alt")).strip()
    )

    labeled_ids = {
        str(lbl["for"]).strip() for lbl in soup.find_all("label") if lbl.get("for")
    }
    inputs_missing_label = 0
    for inp in soup.find_all(["input", "select", "textarea"]):
        inp_type = (inp.get("type") or "").lower()
        if inp_type in {"hidden", "submit", "button", "reset", "image"}:
            continue
        has_aria = bool(inp.get("aria-label") or inp.get("aria-labelledby"))
        has_id_label = bool(inp.get("id") and str(inp.get("id")).strip() in labeled_ids)
        wrapped_in_label = inp.find_parent("label") is not None
        if not (has_aria or has_id_label or wrapped_in_label):
            inputs_missing_label += 1

    empty_links_count = 0
    internal_set: set[str] = set()
    external_set: set[str] = set()

    for anchor in soup.find_all("a", href=True):
        href_raw = str(anchor["href"]).strip()
        if not href_raw or href_raw.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        link_text = anchor.get_text(" ", strip=True)
        has_aria = bool(anchor.get("aria-label") or anchor.get("title") or anchor.find("img"))
        if not link_text and not has_aria:
            empty_links_count += 1

        resolved = normalize_url(urljoin(page_url, href_raw))
        if urlsplit(resolved).scheme not in {"http", "https"}:
            continue
        if is_same_site(resolved, base_host, include_subdomains):
            internal_set.add(resolved)
        else:
            external_set.add(resolved)

    assets_set: set[tuple[str, str]] = set()
    mixed_set: set[str] = set()
    page_is_https = urlsplit(page_url).scheme == "https"

    for img in soup.find_all("img", src=True):
        src = str(img["src"]).strip()
        if src and not src.startswith("data:"):
            u = normalize_url(urljoin(page_url, src))
            if urlsplit(u).scheme in {"http", "https"}:
                assets_set.add(("image", u))
                if page_is_https and urlsplit(u).scheme == "http":
                    mixed_set.add(u)

    for script in soup.find_all("script", src=True):
        src = str(script["src"]).strip()
        if src:
            u = normalize_url(urljoin(page_url, src))
            if urlsplit(u).scheme in {"http", "https"}:
                assets_set.add(("script", u))
                if page_is_https and urlsplit(u).scheme == "http":
                    mixed_set.add(u)

    for link_tag in soup.find_all("link", href=True):
        rels = [r.lower() for r in (link_tag.get("rel") or [])]
        if "stylesheet" in rels:
            href = str(link_tag["href"]).strip()
            if href:
                u = normalize_url(urljoin(page_url, href))
                if urlsplit(u).scheme in {"http", "https"}:
                    assets_set.add(("stylesheet", u))
                    if page_is_https and urlsplit(u).scheme == "http":
                        mixed_set.add(u)

    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    word_count = len(soup.get_text(" ", strip=True).split())

    return {
        "raw_text": text,
        "title": title,
        "meta_desc": meta_desc,
        "meta_robots": meta_robots,
        "viewport_present": viewport_present,
        "og_present": og_present,
        "twitter_present": twitter_present,
        "structured_data_count": structured_data_count,
        "h1_texts": h1_texts,
        "h2_count": h2_count,
        "canonical_url": canonical_href,
        "lang_attr": lang_attr,
        "word_count": word_count,
        "images_total": len(images),
        "images_missing_alt": images_missing_alt,
        "inputs_missing_label": inputs_missing_label,
        "empty_links_count": empty_links_count,
        "internal_links": sorted(internal_set),
        "external_links": sorted(external_set),
        "assets": sorted(assets_set),
        "mixed_content": sorted(mixed_set),
    }


def extract_manifest_dependencies(filename: str, content: str) -> list[str]:
    deps: list[str] = []
    try:
        if filename in {"package.json", "composer.json"}:
            data = json.loads(content)
            for key in ("dependencies", "devDependencies", "peerDependencies", "require", "require-dev"):
                if isinstance(data.get(key), dict):
                    deps.extend(f"{k} ({v})" for k, v in data[key].items())
        elif filename == "requirements.txt":
            for line in content.splitlines():
                clean = line.strip()
                if clean and not clean.startswith("#"):
                    deps.append(clean)
        elif filename in {"pyproject.toml", "Cargo.toml", "Pipfile"}:
            in_deps = False
            for line in content.splitlines():
                s = line.strip()
                if s.startswith("[") and s.endswith("]"):
                    in_deps = "dependencies" in s.lower() or "packages" in s.lower()
                    continue
                if in_deps and "=" in s and not s.startswith("#"):
                    deps.append(s)
        elif filename == "go.mod":
            for line in content.splitlines():
                s = line.strip()
                if s.startswith("require "):
                    deps.append(s.replace("require ", "", 1))
    except Exception:
        pass
    return list(dict.fromkeys(deps))


def looks_like_real_manifest(filename: str, content_type: str, text: str) -> bool:
    lower_ct = content_type.lower()
    snippet = text.lstrip()[:300].lower()
    if "text/html" in lower_ct or snippet.startswith(("<!doctype html", "<html")):
        return False
    if filename.endswith(".json"):
        try:
            return isinstance(json.loads(text), dict)
        except Exception:
            return False
    if filename.startswith(".env"):
        return bool(re.search(r"^[A-Z0-9_]{2,}\s*=", text, re.MULTILINE))
    if filename == ".git/config":
        return "[core]" in text or "[remote" in text
    return len(text.strip()) > 0


def compute_health_score(
    ssl_info: SSLInfo,
    pages: list[PageResult],
    broken: list[BrokenItem],
    manifests: list[ExposedManifest],
    dup_titles: dict[str, list[str]],
    dup_descs: dict[str, list[str]],
) -> tuple[int, str]:
    score = 100

    if not ssl_info.enabled or not ssl_info.valid:
        score -= 20
    elif ssl_info.days_remaining is not None and ssl_info.days_remaining < 14:
        score -= 10

    internal_broken = sum(1 for b in broken if b.kind == "internal_page")
    other_broken = len(broken) - internal_broken
    score -= min(30, internal_broken * 8 + other_broken * 3)

    for m in manifests:
        if m.severity == "CRITICAL":
            score -= 25
        elif m.severity == "HIGH":
            score -= 10

    html_pages = [p for p in pages if p.status and p.status < 400 and "html" in p.content_type.lower()]
    if html_pages:
        avg_missing_headers = sum(len(p.missing_headers) for p in html_pages) / len(html_pages)
        score -= int(avg_missing_headers * 2)

        missing_seo = sum(
            (0 if p.title else 1) + (0 if p.meta_description else 1) + (0 if p.h1_count > 0 else 1)
            for p in html_pages
        )
        score -= min(15, int((missing_seo / len(html_pages)) * 5))

        slow_pages = sum(1 for p in html_pages if p.ttfb_seconds and p.ttfb_seconds > SLOW_TTFB_SECONDS)
        score -= min(10, slow_pages * 2)

        mixed_pages = sum(1 for p in html_pages if p.mixed_content_urls)
        score -= min(10, mixed_pages * 5)

    score -= min(10, (len(dup_titles) + len(dup_descs)) * 2)
    score = max(0, min(100, score))

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return score, grade


async def crawl_and_audit(
    start_url: str,
    max_depth: int,
    max_pages: int | None,
    concurrency: int,
    timeout_seconds: float,
    include_subdomains: bool,
    check_external: bool,
    check_assets: bool,
    console: Console,
) -> AuditReport:
    started_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    timer_start = time.perf_counter()

    dns_info = await asyncio.to_thread(inspect_dns, start_url)
    ssl_info = await asyncio.to_thread(inspect_ssl_certificate, start_url, min(timeout_seconds, 8.0))

    base_host = (urlsplit(start_url).hostname or "").lower()
    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    connector = aiohttp.TCPConnector(limit=concurrency, ssl=False)
    headers = {"User-Agent": USER_AGENT}

    pages_by_url: dict[str, PageResult] = {}
    broken_by_key: dict[tuple[str, str], BrokenItem] = {}
    visited_pages: set[str] = set()
    queued_pages: set[str] = {start_url}
    queue: deque[tuple[str, str, int]] = deque([(start_url, "INICIO", 0)])

    external_targets: dict[str, str] = {}
    asset_targets: dict[tuple[str, str], str] = {}
    sem = asyncio.Semaphore(concurrency)

    async def process_page(
        session: aiohttp.ClientSession, url: str, depth: int
    ) -> tuple[PageResult, list[tuple[str, str]]]:
        async with sem:
            status, ttfb, total, error, resp_headers, final_url, hops, body = (
                await fetch_with_redirects(session, url, method="GET", read_body=True)
            )

        content_type = resp_headers.get("Content-Type", "") if resp_headers else ""
        server_hdr = resp_headers.get("Server", "") if resp_headers else ""
        cache_hdr = resp_headers.get("Cache-Control", "") if resp_headers else ""
        size_bytes = len(body)

        if error or status is None:
            return (
                PageResult(
                    url=url,
                    final_url=final_url,
                    depth=depth,
                    status=status,
                    ttfb_seconds=ttfb,
                    total_seconds=total,
                    size_bytes=size_bytes,
                    content_type=content_type,
                    server_header=server_hdr,
                    cache_control=cache_hdr,
                    redirect_chain=hops,
                    error=error,
                ),
                [],
            )

        missing_sec = [h for h in SECURITY_HEADERS if not (resp_headers and resp_headers.get(h))]
        cookie_issues = parse_cookies(final_url, resp_headers)

        if "html" in content_type.lower() and body:
            parsed = parse_html_document(final_url, body, base_host, include_subdomains)
            techs = detect_technologies(parsed["raw_text"], resp_headers)
            return (
                PageResult(
                    url=url,
                    final_url=final_url,
                    depth=depth,
                    status=status,
                    ttfb_seconds=ttfb,
                    total_seconds=total,
                    size_bytes=size_bytes,
                    content_type=content_type,
                    server_header=server_hdr,
                    cache_control=cache_hdr,
                    redirect_chain=hops,
                    title=parsed["title"],
                    title_length=len(parsed["title"]),
                    meta_description=parsed["meta_desc"],
                    description_length=len(parsed["meta_desc"]),
                    meta_robots=parsed["meta_robots"],
                    h1_count=len(parsed["h1_texts"]),
                    h1_texts=parsed["h1_texts"],
                    h2_count=parsed["h2_count"],
                    canonical_url=parsed["canonical_url"],
                    lang_attr=parsed["lang_attr"],
                    viewport_present=parsed["viewport_present"],
                    og_tags_present=parsed["og_present"],
                    twitter_cards_present=parsed["twitter_present"],
                    structured_data_count=parsed["structured_data_count"],
                    word_count=parsed["word_count"],
                    images_total=parsed["images_total"],
                    images_missing_alt=parsed["images_missing_alt"],
                    inputs_missing_label=parsed["inputs_missing_label"],
                    empty_links_count=parsed["empty_links_count"],
                    missing_headers=missing_sec,
                    mixed_content_urls=parsed["mixed_content"],
                    cookie_issues=cookie_issues,
                    internal_links=parsed["internal_links"],
                    external_links=parsed["external_links"],
                    asset_urls=[u for _, u in parsed["assets"]],
                    detected_tech=techs,
                ),
                parsed["assets"],
            )

        techs = detect_technologies("", resp_headers)
        return (
            PageResult(
                url=url,
                final_url=final_url,
                depth=depth,
                status=status,
                ttfb_seconds=ttfb,
                total_seconds=total,
                size_bytes=size_bytes,
                content_type=content_type,
                server_header=server_hdr,
                cache_control=cache_hdr,
                redirect_chain=hops,
                missing_headers=missing_sec,
                cookie_issues=cookie_issues,
                detected_tech=techs,
            ),
            [],
        )

    async with aiohttp.ClientSession(timeout=timeout, connector=connector, headers=headers) as session:
        with Progress(
            SpinnerColumn(),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            crawl_task = progress.add_task("Rastreando paginas internas...", total=1)

            while queue and (max_pages is None or len(visited_pages) < max_pages):
                batch: list[tuple[str, str, int]] = []
                while (
                    queue
                    and len(batch) < concurrency
                    and (max_pages is None or (len(visited_pages) + len(batch)) < max_pages)
                ):
                    u, src, d = queue.popleft()
                    if u not in visited_pages:
                        visited_pages.add(u)
                        batch.append((u, src, d))

                if not batch:
                    break

                results = await asyncio.gather(
                    *(process_page(session, u, d) for u, _, d in batch)
                )

                for (req_url, src_url, depth), (page, page_assets) in zip(batch, results):
                    pages_by_url[req_url] = page
                    if page.status is None or page.status >= 400 or page.error:
                        broken_by_key.setdefault(
                            ("internal_page", req_url),
                            BrokenItem(
                                url=req_url,
                                kind="internal_page",
                                source_page=src_url,
                                status=page.status,
                                reason=page.error or f"HTTP {page.status}",
                            ),
                        )

                    for ext in page.external_links:
                        external_targets.setdefault(ext, req_url)

                    for kind, asset_u in page_assets:
                        asset_targets.setdefault((kind, asset_u), req_url)

                    if depth < max_depth:
                        for nxt in page.internal_links:
                            if nxt not in queued_pages and (
                                max_pages is None or len(queued_pages) < max_pages
                            ):
                                queued_pages.add(nxt)
                                queue.append((nxt, req_url, depth + 1))

                discovered_total = len(pages_by_url) + len(queue)
                if max_pages is not None:
                    discovered_total = min(max_pages, discovered_total)
                progress.update(
                    crawl_task,
                    completed=len(pages_by_url),
                    total=max(1, discovered_total),
                )

            asset_checks: list[ResourceCheck] = []
            if check_assets and asset_targets:
                asset_task = progress.add_task(
                    "Verificando recursos (imagenes/JS/CSS)...", total=len(asset_targets)
                )

                async def check_one_asset(kind: str, a_url: str, src_page: str) -> ResourceCheck:
                    async with sem:
                        st, ttfb, _, err, _, _, _, _ = await fetch_with_redirects(
                            session, a_url, method="HEAD", read_body=False
                        )
                        if st in {403, 405} or st is None:
                            st, ttfb, _, err, _, _, _, _ = await fetch_with_redirects(
                                session, a_url, method="GET", read_body=False
                            )
                        progress.advance(asset_task)
                        return ResourceCheck(
                            url=a_url,
                            kind=kind,
                            source_page=src_page,
                            status=st,
                            latency_seconds=ttfb,
                            error=err,
                        )

                asset_checks = await asyncio.gather(
                    *(check_one_asset(k, u, s) for (k, u), s in asset_targets.items())
                )
                for chk in asset_checks:
                    if chk.status is None or chk.status >= 400 or chk.error:
                        broken_by_key.setdefault(
                            (chk.kind, chk.url),
                            BrokenItem(
                                url=chk.url,
                                kind=chk.kind,
                                source_page=chk.source_page,
                                status=chk.status,
                                reason=chk.error or f"HTTP {chk.status}",
                            ),
                        )

            external_checks: list[ResourceCheck] = []
            if check_external and external_targets:
                ext_task = progress.add_task(
                    "Verificando enlaces externos...", total=len(external_targets)
                )

                async def check_one_external(e_url: str, src_page: str) -> ResourceCheck:
                    async with sem:
                        st, ttfb, _, err, _, _, _, _ = await fetch_with_redirects(
                            session, e_url, method="HEAD", read_body=False
                        )
                        if st in {403, 405, 429} or st is None:
                            st, ttfb, _, err, _, _, _, _ = await fetch_with_redirects(
                                session, e_url, method="GET", read_body=False
                            )
                        progress.advance(ext_task)
                        return ResourceCheck(
                            url=e_url,
                            kind="external_link",
                            source_page=src_page,
                            status=st,
                            latency_seconds=ttfb,
                            error=err,
                        )

                external_checks = await asyncio.gather(
                    *(check_one_external(u, s) for u, s in external_targets.items())
                )
                for chk in external_checks:
                    if chk.status is None or chk.status >= 400 or chk.error:
                        broken_by_key.setdefault(
                            ("external_link", chk.url),
                            BrokenItem(
                                url=chk.url,
                                kind="external_link",
                                source_page=chk.source_page,
                                status=chk.status,
                                reason=chk.error or f"HTTP {chk.status}",
                            ),
                        )

            probe_task = progress.add_task(
                "Sondeando archivos del sitio y manifiestos...",
                total=len(DISCOVERY_FILES) + len(EXPOSED_MANIFESTS),
            )
            root_origin = f"{urlsplit(start_url).scheme}://{urlsplit(start_url).netloc}/"

            site_files: list[SiteFileStatus] = []
            for fname in DISCOVERY_FILES:
                f_url = urljoin(root_origin, fname)
                st, _, _, err, resp_h, _, _, body = await fetch_with_redirects(
                    session, f_url, method="GET", read_body=True
                )
                ct = (resp_h.get("Content-Type", "") if resp_h else "").lower()
                exists = bool(
                    st is not None
                    and 200 <= st < 300
                    and err is None
                    and not (fname != "favicon.ico" and "text/html" in ct)
                )
                site_files.append(
                    SiteFileStatus(
                        filename=fname,
                        url=f_url,
                        status=st,
                        exists=exists,
                        size_bytes=len(body) if exists else 0,
                        note="Encontrado" if exists else (err or f"HTTP {st}"),
                    )
                )
                progress.advance(probe_task)

            exposed_manifests: list[ExposedManifest] = []
            for mname in EXPOSED_MANIFESTS:
                m_url = urljoin(root_origin, mname)
                st, _, _, err, resp_h, _, _, body = await fetch_with_redirects(
                    session, m_url, method="GET", read_body=True
                )
                ct = resp_h.get("Content-Type", "") if resp_h else ""
                text_body = body.decode("utf-8", errors="replace")
                if st == 200 and err is None and looks_like_real_manifest(mname, ct, text_body):
                    if mname.startswith((".env", ".git/")):
                        sev = "CRITICAL"
                    elif mname == ".well-known/security.txt":
                        sev = "INFO"
                    else:
                        sev = "HIGH"
                    deps = extract_manifest_dependencies(mname, text_body)
                    preview = " | ".join(
                        line.strip() for line in text_body.splitlines()[:4] if line.strip()
                    )[:180]
                    exposed_manifests.append(
                        ExposedManifest(
                            filename=mname,
                            url=m_url,
                            status=st,
                            severity=sev,
                            dependencies=deps,
                            preview=preview,
                        )
                    )
                progress.advance(probe_task)

    pages = list(pages_by_url.values())
    broken_items = list(broken_by_key.values())

    title_map: dict[str, set[str]] = {}
    desc_map: dict[str, set[str]] = {}
    all_tech: set[str] = set()

    for p in pages:
        all_tech.update(p.detected_tech)
        if p.status and p.status < 400 and "html" in p.content_type.lower():
            if p.title:
                title_map.setdefault(p.title, set()).add(p.url)
            if p.meta_description:
                desc_map.setdefault(p.meta_description, set()).add(p.url)

    dup_titles = {k: sorted(v) for k, v in title_map.items() if len(v) > 1}
    dup_descs = {k: sorted(v) for k, v in desc_map.items() if len(v) > 1}

    score, grade = compute_health_score(
        ssl_info, pages, broken_items, exposed_manifests, dup_titles, dup_descs
    )

    return AuditReport(
        target_url=start_url,
        started_at=started_at,
        duration_seconds=round(time.perf_counter() - timer_start, 2),
        max_depth=max_depth,
        health_score=score,
        grade=grade,
        dns_info=dns_info,
        ssl_info=ssl_info,
        detected_stack=sorted(all_tech),
        pages=pages,
        broken_items=broken_items,
        external_checks=external_checks,
        asset_checks=asset_checks,
        site_files=site_files,
        exposed_manifests=exposed_manifests,
        duplicate_titles=dup_titles,
        duplicate_descriptions=dup_descs,
    )


def render_terminal_report(report: AuditReport, console: Console) -> None:
    score_color = "green" if report.health_score >= 80 else ("yellow" if report.health_score >= 60 else "red")
    ssl_summary = (
        f"[green]Valido[/green] ({report.ssl_info.protocol}, {report.ssl_info.cipher}, "
        f"{report.ssl_info.days_remaining}d restantes, {report.ssl_info.issuer})"
        if report.ssl_info.valid
        else f"[red]Invalido/Desactivado[/red] ({report.ssl_info.error})"
    )
    ips = ", ".join(report.dns_info.ipv4 + report.dns_info.ipv6) or (report.dns_info.error or "N/A")
    stack_summary = ", ".join(report.detected_stack) if report.detected_stack else "No detectado"

    summary_text = (
        f"[bold]Objetivo:[/bold] [underline]{report.target_url}[/underline]\n"
        f"[bold]Puntuacion:[/bold] [{score_color}]{report.health_score}/100 (Nota {report.grade})[/{score_color}]   "
        f"[bold]Duracion:[/bold] {report.duration_seconds}s   "
        f"[bold]Paginas:[/bold] {len(report.pages)}   "
        f"[bold]Recursos:[/bold] {len(report.asset_checks)}   "
        f"[bold]Enlaces Ext:[/bold] {len(report.external_checks)}   "
        f"[bold]Rotos:[/bold] {len(report.broken_items)}\n"
        f"[bold]DNS / IPs:[/bold] {ips}\n"
        f"[bold]SSL/TLS:[/bold] {ssl_summary}\n"
        f"[bold]Tecnologias:[/bold] {stack_summary}"
    )
    console.print()
    console.print(Panel(summary_text, title=f"Web Health Spider v{VERSION}", border_style="cyan"))

    p_table = Table(title="1. Paginas Rastreadas (Rendimiento, SEO, Accesibilidad y Seguridad)")
    p_table.add_column("URL", overflow="fold", max_width=42)
    p_table.add_column("HTTP", justify="center")
    p_table.add_column("TTFB / Total", justify="right")
    p_table.add_column("Tamano", justify="right")
    p_table.add_column("Hallazgos SEO y A11y", overflow="fold")
    p_table.add_column("Cabeceras Seguridad", overflow="fold")

    for p in report.pages:
        st_str = str(p.status) if p.status is not None else "ERR"
        st_col = "green" if (p.status and p.status < 400) else "red"
        timing = (
            f"{p.ttfb_seconds:.2f}s / {p.total_seconds:.2f}s"
            if p.ttfb_seconds is not None and p.total_seconds is not None
            else "-"
        )
        size_kb = f"{p.size_bytes / 1024:.1f} KB"

        issues: list[str] = []
        if p.error:
            issues.append(f"[red]{p.error}[/red]")
        elif "html" in p.content_type.lower():
            if not p.title:
                issues.append("sin <title>")
            elif p.title_length > 65:
                issues.append(f"title largo ({p.title_length}c)")
            if not p.meta_description:
                issues.append("sin meta desc")
            if p.h1_count == 0:
                issues.append("sin <h1>")
            elif p.h1_count > 1:
                issues.append(f"multiples <h1> ({p.h1_count})")
            if not p.lang_attr:
                issues.append("sin lang")
            if not p.viewport_present:
                issues.append("sin viewport")
            if p.images_missing_alt > 0:
                issues.append(f"{p.images_missing_alt}/{p.images_total} img sin alt")
            if p.inputs_missing_label > 0:
                issues.append(f"{p.inputs_missing_label} inputs sin label")
            if p.empty_links_count > 0:
                issues.append(f"{p.empty_links_count} enlaces vacios")
            if p.mixed_content_urls:
                issues.append(f"[red]{len(p.mixed_content_urls)} mixed-content[/red]")
            if p.cookie_issues:
                issues.append(f"{len(p.cookie_issues)} cookies debiles")
        if p.ttfb_seconds and p.ttfb_seconds > SLOW_TTFB_SECONDS:
            issues.append("[yellow]TTFB lento[/yellow]")
        if p.size_bytes > LARGE_PAGE_BYTES:
            issues.append("[yellow]pagina pesada[/yellow]")

        sec_str = (
            f"Faltan {len(p.missing_headers)}: {', '.join(p.missing_headers)}"
            if p.missing_headers
            else "[green]Todas presentes[/green]"
        )

        p_table.add_row(
            p.url,
            f"[{st_col}]{st_str}[/{st_col}]",
            timing,
            size_kb,
            ", ".join(issues) if issues else "[green]OK[/green]",
            sec_str,
        )
    console.print(p_table)

    b_table = Table(title="2. Enlaces y Recursos Rotos")
    b_table.add_column("Tipo", style="magenta")
    b_table.add_column("URL Rota", overflow="fold", max_width=50)
    b_table.add_column("Origen", overflow="fold", max_width=40)
    b_table.add_column("Estado / Motivo", style="red")

    if report.broken_items:
        for b in report.broken_items:
            b_table.add_row(
                b.kind,
                b.url,
                b.source_page,
                f"HTTP {b.status}" if b.status else b.reason,
            )
    else:
        b_table.add_row("-", "-", "-", "[green]0 enlaces o recursos rotos[/green]")
    console.print(b_table)

    m_table = Table(title="3. Manifiestos de Paquetes y Archivos Sensibles Expuestos")
    m_table.add_column("Severidad")
    m_table.add_column("Archivo")
    m_table.add_column("URL", overflow="fold")
    m_table.add_column("Paquetes / Contenido", overflow="fold", max_width=55)

    if report.exposed_manifests:
        for m in report.exposed_manifests:
            sev_col = "red" if m.severity == "CRITICAL" else ("yellow" if m.severity == "HIGH" else "cyan")
            details = (
                f"{len(m.dependencies)} paquetes: {', '.join(m.dependencies)}"
                if m.dependencies
                else m.preview
            )
            m_table.add_row(f"[{sev_col}]{m.severity}[/{sev_col}]", m.filename, m.url, details)
    else:
        m_table.add_row("[green]SEGURO[/green]", "Ninguno", "-", "Sin manifiestos ni .env expuestos")
    console.print(m_table)

    f_table = Table(title="4. Archivos Estandar del Sitio")
    f_table.add_column("Archivo")
    f_table.add_column("Estado")
    f_table.add_column("Tamano", justify="right")
    for sf in report.site_files:
        f_table.add_row(
            sf.filename,
            "[green]Encontrado[/green]" if sf.exists else f"[yellow]No encontrado ({sf.note})[/yellow]",
            f"{sf.size_bytes} B" if sf.exists else "-",
        )
    console.print(f_table)

    if report.duplicate_titles or report.duplicate_descriptions:
        d_table = Table(title="5. Metadatos SEO Duplicados")
        d_table.add_column("Tipo")
        d_table.add_column("Valor", overflow="fold", max_width=45)
        d_table.add_column("URLs Afectadas", overflow="fold")
        for val, urls in report.duplicate_titles.items():
            d_table.add_row("Title duplicado", val, ", ".join(urls))
        for val, urls in report.duplicate_descriptions.items():
            d_table.add_row("Description duplicada", val, ", ".join(urls))
        console.print(d_table)


def build_markdown_report(report: AuditReport) -> str:
    lines = [
        f"# Informe Web Health Spider (v{VERSION})",
        "",
        f"- **Objetivo:** {report.target_url}",
        f"- **Fecha:** {report.started_at}",
        f"- **Puntuacion:** **{report.health_score}/100 (Nota {report.grade})**",
        f"- **Duracion:** {report.duration_seconds}s",
        f"- **DNS IPv4:** {', '.join(report.dns_info.ipv4) or 'N/A'}",
        f"- **DNS IPv6:** {', '.join(report.dns_info.ipv6) or 'N/A'}",
        f"- **SSL/TLS:** {'Valido' if report.ssl_info.valid else 'Invalido'} ({report.ssl_info.protocol}, caduca {report.ssl_info.expires_at})",
        f"- **Stack Tecnologico:** {', '.join(report.detected_stack) or 'No detectado'}",
        "",
        "## 1. Paginas Rastreadas",
        "",
        "| URL | HTTP | TTFB | Total | Tamano | Title | H1 | Img sin Alt | Cabeceras Faltantes |",
        "|---|---:|---:|---:|---:|---|---:|---:|---|",
    ]
    for p in report.pages:
        ttfb = f"{p.ttfb_seconds:.2f}s" if p.ttfb_seconds is not None else "N/A"
        tot = f"{p.total_seconds:.2f}s" if p.total_seconds is not None else "N/A"
        title_clean = (p.title or "SIN TITLE").replace("|", "/")
        lines.append(
            f"| {p.url} | {p.status or 'ERR'} | {ttfb} | {tot} | {p.size_bytes / 1024:.1f} KB "
            f"| {title_clean} | {p.h1_count} | {p.images_missing_alt}/{p.images_total} "
            f"| {', '.join(p.missing_headers) or 'Ninguna'} |"
        )

    lines.extend(["", "## 2. Enlaces y Recursos Rotos", ""])
    if report.broken_items:
        lines.extend(["| Tipo | URL | Origen | Motivo |", "|---|---|---|---|"])
        for b in report.broken_items:
            lines.append(f"| {b.kind} | {b.url} | {b.source_page} | {b.reason} |")
    else:
        lines.append("0 enlaces o recursos rotos encontrados.")

    lines.extend(["", "## 3. Manifiestos Expuestos", ""])
    if report.exposed_manifests:
        for m in report.exposed_manifests:
            lines.append(f"### [{m.severity}] `{m.filename}` ({m.url})")
            if m.dependencies:
                for d in m.dependencies:
                    lines.append(f"- `{d}`")
            elif m.preview:
                lines.append(f"Vista previa: `{m.preview}`")
    else:
        lines.append("Sin manifiestos ni archivos sensibles expuestos.")

    if report.duplicate_titles or report.duplicate_descriptions:
        lines.extend(["", "## 4. Metadatos SEO Duplicados", ""])
        for title_val, urls in report.duplicate_titles.items():
            lines.append(f"- **Title duplicado** (`{title_val}`): {', '.join(urls)}")
        for desc_val, urls in report.duplicate_descriptions.items():
            lines.append(f"- **Description duplicada** (`{desc_val}`): {', '.join(urls)}")

    return "\n".join(lines) + "\n"


def build_html_report(report: AuditReport) -> str:
    esc = html.escape
    rows_pages = "\n".join(
        f"<tr><td>{esc(p.url)}</td><td>{p.status or 'ERR'}</td>"
        f"<td>{f'{p.ttfb_seconds:.2f}s' if p.ttfb_seconds is not None else '-'}</td>"
        f"<td>{p.size_bytes / 1024:.1f} KB</td>"
        f"<td>{esc(p.title or 'SIN TITLE')}</td>"
        f"<td>{esc(', '.join(p.missing_headers) or 'Ninguna')}</td></tr>"
        for p in report.pages
    )
    rows_broken = "\n".join(
        f"<tr><td>{esc(b.kind)}</td><td>{esc(b.url)}</td><td>{esc(b.source_page)}</td><td>{esc(b.reason)}</td></tr>"
        for b in report.broken_items
    ) or "<tr><td colspan='4'>0 enlaces o recursos rotos encontrados</td></tr>"

    rows_manifests = "\n".join(
        f"<tr><td>{esc(m.severity)}</td><td>{esc(m.filename)}</td><td>{esc(m.url)}</td>"
        f"<td>{esc(', '.join(m.dependencies) if m.dependencies else m.preview)}</td></tr>"
        for m in report.exposed_manifests
    ) or "<tr><td colspan='4'>Sin manifiestos ni archivos sensibles expuestos</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Informe Web Health Spider — {esc(report.target_url)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
  .card {{ background: #1e293b; padding: 1.5rem; border-radius: 10px; margin-bottom: 1.5rem; }}
  h1, h2 {{ color: #38bdf8; margin-top: 0; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 0.5rem; font-size: 0.9rem; }}
  th, td {{ border-bottom: 1px solid #334155; padding: 0.6rem; text-align: left; word-break: break-word; }}
  th {{ background: #0f172a; color: #94a3b8; }}
  .score {{ font-size: 1.8rem; font-weight: bold; color: #4ade80; }}
</style>
</head>
<body>
<div class="card">
  <h1>Web Health Spider v{VERSION}</h1>
  <p><strong>Objetivo:</strong> {esc(report.target_url)} | <strong>Fecha:</strong> {esc(report.started_at)}</p>
  <p class="score">Puntuacion: {report.health_score}/100 (Nota {esc(report.grade)})</p>
  <p><strong>Stack detectado:</strong> {esc(', '.join(report.detected_stack) or 'No detectado')}</p>
</div>
<div class="card">
  <h2>1. Paginas Rastreadas ({len(report.pages)})</h2>
  <table><thead><tr><th>URL</th><th>HTTP</th><th>TTFB</th><th>Tamano</th><th>Title</th><th>Cabeceras Faltantes</th></tr></thead>
  <tbody>{rows_pages}</tbody></table>
</div>
<div class="card">
  <h2>2. Enlaces y Recursos Rotos ({len(report.broken_items)})</h2>
  <table><thead><tr><th>Tipo</th><th>URL</th><th>Origen</th><th>Motivo</th></tr></thead>
  <tbody>{rows_broken}</tbody></table>
</div>
<div class="card">
  <h2>3. Manifiestos Expuestos ({len(report.exposed_manifests)})</h2>
  <table><thead><tr><th>Severidad</th><th>Archivo</th><th>URL</th><th>Detalles</th></tr></thead>
  <tbody>{rows_manifests}</tbody></table>
</div>
</body>
</html>
"""


def save_report_to_folder(report: AuditReport, fmt: str, base_dir: Path) -> Path:
    host_slug = re.sub(r"[^a-zA-Z0-9.-]+", "_", urlsplit(report.target_url).netloc).strip("_") or "sitio"
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    ext = {"html": ".html", "md": ".md", "json": ".json"}[fmt]
    out_path = base_dir / f"audit_{host_slug}_{stamp}{ext}"

    if fmt == "json":
        out_path.write_text(
            json.dumps(asdict(report), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    elif fmt == "md":
        out_path.write_text(build_markdown_report(report), encoding="utf-8")
    elif fmt == "html":
        out_path.write_text(build_html_report(report), encoding="utf-8")
    return out_path


async def interactive_loop() -> int:
    console = Console()
    script_dir = Path(__file__).resolve().parent

    console.print(
        Panel(
            "[bold cyan]Web Health Spider v3.0[/bold cyan]\n"
            "Auditor web completo: enlaces, recursos, SSL/TLS, DNS, seguridad, SEO, stack y manifiestos.",
            border_style="cyan",
        )
    )

    while True:
        raw_url = Prompt.ask("\n[bold green]Introduce la URL a analizar[/bold green]")
        try:
            target_url = validate_start_url(raw_url)
        except ValueError as exc:
            console.print(f"[bold red]Error:[/bold red] {exc}")
            continue

        output_mode = Prompt.ask(
            "[bold cyan]Donde quieres el resultado?[/bold cyan]",
            choices=["consola", "archivo", "ambos"],
            default="ambos",
        )

        file_format = "html"
        if output_mode in {"archivo", "ambos"}:
            file_format = Prompt.ask(
                "[bold cyan]Formato del archivo en la carpeta[/bold cyan]",
                choices=["html", "md", "json"],
                default="html",
            )

        depth = IntPrompt.ask(
            "[bold cyan]Profundidad maxima de rastreo[/bold cyan]",
            default=2,
        )
        depth = max(0, depth)

        include_subdomains = Confirm.ask(
            "[bold cyan]Incluir subdominios del mismo dominio?[/bold cyan]",
            default=False,
        )

        console.print()
        try:
            report = await crawl_and_audit(
                start_url=target_url,
                max_depth=depth,
                max_pages=None,
                concurrency=20,
                timeout_seconds=15.0,
                include_subdomains=include_subdomains,
                check_external=True,
                check_assets=True,
                console=console,
            )

            if output_mode in {"consola", "ambos"}:
                render_terminal_report(report, console)

            if output_mode in {"archivo", "ambos"}:
                saved_path = save_report_to_folder(report, file_format, script_dir)
                console.print(
                    f"\n[bold green]Archivo guardado en la carpeta:[/bold green] {saved_path}"
                )
        except Exception as exc:
            console.print(f"[bold red]Error durante el analisis:[/bold red] {exc}")

        if not Confirm.ask("\n[bold yellow]Quieres hacer otro chequeo?[/bold yellow]", default=True):
            console.print("[cyan]Cerrando Web Health Spider. Hasta pronto.[/cyan]")
            break

    return 0


def main() -> int:
    try:
        return asyncio.run(interactive_loop())
    except KeyboardInterrupt:
        Console(stderr=True).print("\n[yellow]Ejecucion cancelada por el usuario.[/yellow]")
        return 130


if __name__ == "__main__":
    sys.exit(main())