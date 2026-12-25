"""
Tools 6-10: Web, Network & Security Auditing (100% SSRF-Hardened)
  6. tls-inspect      — Live TLS/SSL certificate expiry, issuer, SANs, cipher & protocol version
  7. security-headers — Audit HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy (A-F grade)
  8. seo-audit        — SEO score (0-100), title/meta lengths, H1/canonical/OG/alt coverage
  9. url-reachability — Live URL status, hop-by-hop redirect chain, TTFB ms, content-type
 10. tech-detect      — Detect web stack & CDN/frameworks from headers + HTML signatures
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any
from bs4 import BeautifulSoup

TIMEOUT_SEC = 8
MAX_BYTES = 1_000_000


class SSRFBlockedError(ValueError):
    pass


def validate_public_host(host: str, port: int = 443) -> str:
    h = host.strip().lower().rstrip(".")
    if not h or h in ("localhost", "localhost.localdomain") or h.endswith(".local") or h.endswith(".internal"):
        raise SSRFBlockedError("Local/internal hostnames are blocked.")
    try:
        infos = socket.getaddrinfo(h, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for '{h}'.") from exc
    if not infos:
        raise ValueError(f"No IP addresses found for '{h}'.")
    for info in infos:
        ip_obj = ipaddress.ip_address(info[4][0])
        if not ip_obj.is_global or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
            raise SSRFBlockedError(f"Host resolves to non-public IP ({info[4][0]}).")
    return h


def validate_public_url(url: str) -> str:
    p = urllib.parse.urlparse(url.strip())
    if p.scheme not in ("http", "https") or not p.hostname:
        raise SSRFBlockedError("Only public http:// and https:// URLs are allowed.")
    validate_public_host(p.hostname, p.port or (443 if p.scheme == "https" else 80))
    return p.geturl()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_url_trace(url: str, max_hops: int = 5, read_body: bool = True) -> dict[str, Any]:
    current = validate_public_url(url)
    opener = urllib.request.build_opener(_NoRedirect())
    hops: list[dict[str, Any]] = []
    final_headers: dict[str, str] = {}
    body_text = ""
    final_status = 0

    for _ in range(max_hops + 1):
        req = urllib.request.Request(current, headers={"User-Agent": "AgentToolbox/1.0 (+https://github.com/csndrdre/agent-toolbox-api)"})
        t0 = time.perf_counter()
        try:
            with opener.open(req, timeout=TIMEOUT_SEC) as resp:
                ms = round((time.perf_counter() - t0) * 1000, 1)
                final_status = resp.status
                final_headers = {k.lower(): v for k, v in resp.headers.items()}
                hops.append({"url": current, "status": final_status, "latency_ms": ms})
                if read_body:
                    raw = resp.read(MAX_BYTES)
                    body_text = raw.decode(resp.headers.get_content_charset() or "utf-8", errors="replace")
                break
        except urllib.error.HTTPError as exc:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            final_status = exc.code
            final_headers = {k.lower(): v for k, v in exc.headers.items()}
            hops.append({"url": current, "status": exc.code, "latency_ms": ms})
            if exc.code in (301, 302, 303, 307, 308) and exc.headers.get("Location"):
                current = validate_public_url(urllib.parse.urljoin(current, exc.headers["Location"]))
                continue
            break

    return {
        "final_url": current,
        "status": final_status,
        "hops": hops,
        "total_latency_ms": round(sum(h["latency_ms"] for h in hops), 1),
        "headers": final_headers,
        "body": body_text,
    }


# ---------------------------------------------------------------------------
# Tool 6: TLS Certificate Inspector
# ---------------------------------------------------------------------------
def inspect_tls(hostname: str, port: int = 443) -> dict[str, Any]:
    clean_host = hostname.strip()
    if "://" in clean_host:
        clean_host = urllib.parse.urlparse(clean_host).hostname or clean_host
    host = validate_public_host(clean_host, port)
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=TIMEOUT_SEC) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            proto = ssock.version()
            cipher = ssock.cipher()

    not_after_s = cert.get("notAfter", "")
    not_before_s = cert.get("notBefore", "")
    exp_dt = datetime.strptime(not_after_s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (exp_dt - datetime.now(timezone.utc)).days
    subject = {k: v for rdn in cert.get("subject", ()) for k, v in rdn}
    issuer = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]

    return {
        "hostname": host,
        "port": port,
        "valid_now": days_left > 0,
        "expiring_soon": days_left <= 30,
        "days_remaining": days_left,
        "not_before": not_before_s,
        "not_after": not_after_s,
        "tls_version": proto,
        "cipher": cipher[0] if cipher else None,
        "subject_cn": subject.get("commonName"),
        "issuer_org": issuer.get("organizationName") or issuer.get("commonName"),
        "san_count": len(sans),
        "sans": sans[:25],
    }


# ---------------------------------------------------------------------------
# Tool 7: HTTP Security Headers Audit
# ---------------------------------------------------------------------------
def audit_security_headers(url: str) -> dict[str, Any]:
    trace = fetch_url_trace(url, read_body=False)
    h = trace["headers"]
    checks = [
        ("strict-transport-security", 25, "Enforces HTTPS via HSTS"),
        ("content-security-policy", 25, "Mitigates XSS and injection attacks"),
        ("x-content-type-options", 15, "Prevents MIME-sniffing (nosniff)"),
        ("x-frame-options", 15, "Prevents clickjacking (DENY / SAMEORIGIN)"),
        ("referrer-policy", 10, "Controls sensitive URL leakage"),
        ("permissions-policy", 10, "Restricts browser APIs (camera/mic/geo)"),
    ]
    score = 0
    results = []
    missing = []
    for name, weight, purpose in checks:
        val = h.get(name)
        present = bool(val)
        if present:
            score += weight
        else:
            missing.append(name)
        results.append({"header": name, "present": present, "value": val, "weight": weight, "purpose": purpose})

    grade = "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 60 else ("D" if score >= 40 else "F")))
    return {
        "final_url": trace["final_url"],
        "http_status": trace["status"],
        "score": score,
        "grade": grade,
        "missing_headers": missing,
        "checks": results,
    }


# ---------------------------------------------------------------------------
# Tool 8: SEO Page Audit
# ---------------------------------------------------------------------------
def audit_seo(url: str | None = None, html: str | None = None) -> dict[str, Any]:
    source_url = url
    if url:
        trace = fetch_url_trace(url, read_body=True)
        html = trace["body"]
        source_url = trace["final_url"]
    if not html:
        raise ValueError("Provide either 'url' or 'html'.")

    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if (soup.title and soup.title.string) else ""
    meta_desc_tag = soup.find("meta", attrs={"name": "description"})
    meta_desc = str(meta_desc_tag.get("content", "")).strip() if meta_desc_tag else ""
    h1s = [h.get_text(" ", strip=True) for h in soup.find_all("h1")]
    canonical = soup.find("link", rel=lambda r: r and "canonical" in (r if isinstance(r, list) else [r]))
    og_title = soup.find("meta", property="og:title")
    viewport = soup.find("meta", attrs={"name": "viewport"})
    imgs = soup.find_all("img")
    imgs_with_alt = sum(1 for im in imgs if str(im.get("alt", "")).strip())

    score = 0
    issues: list[str] = []
    if 10 <= len(title) <= 65:
        score += 20
    else:
        issues.append(f"Title length is {len(title)} chars (ideal 10-65).")
    if 50 <= len(meta_desc) <= 165:
        score += 20
    else:
        issues.append(f"Meta description length is {len(meta_desc)} chars (ideal 50-165).")
    if len(h1s) == 1:
        score += 20
    else:
        issues.append(f"Found {len(h1s)} H1 tags (ideal: exactly 1).")
    if canonical and canonical.get("href"):
        score += 15
    else:
        issues.append("Missing canonical link tag.")
    if og_title:
        score += 10
    else:
        issues.append("Missing og:title OpenGraph tag.")
    if viewport:
        score += 10
    else:
        issues.append("Missing mobile viewport meta tag.")
    if not imgs or imgs_with_alt == len(imgs):
        score += 5
    else:
        issues.append(f"{len(imgs) - imgs_with_alt}/{len(imgs)} images missing alt text.")

    return {
        "url": source_url,
        "seo_score": score,
        "title": title,
        "title_length": len(title),
        "meta_description": meta_desc,
        "meta_description_length": len(meta_desc),
        "h1_count": len(h1s),
        "h1_samples": h1s[:3],
        "has_canonical": bool(canonical and canonical.get("href")),
        "has_og_title": bool(og_title),
        "image_alt_coverage": f"{imgs_with_alt}/{len(imgs)}",
        "issues": issues,
    }


# ---------------------------------------------------------------------------
# Tool 9: URL Reachability & Redirect Chain
# ---------------------------------------------------------------------------
def check_url_reachability(url: str) -> dict[str, Any]:
    trace = fetch_url_trace(url, read_body=False)
    return {
        "reachable": 200 <= trace["status"] < 400,
        "status": trace["status"],
        "final_url": trace["final_url"],
        "redirect_count": max(0, len(trace["hops"]) - 1),
        "total_latency_ms": trace["total_latency_ms"],
        "content_type": trace["headers"].get("content-type"),
        "server": trace["headers"].get("server"),
        "hops": trace["hops"],
    }


# ---------------------------------------------------------------------------
# Tool 10: Website Technology Stack Detector
# ---------------------------------------------------------------------------
TECH_RULES = [
    ("Cloudflare", "CDN/WAF", lambda h, b: "cloudflare" in h.get("server", "").lower() or "cf-ray" in h),
    ("Render", "Hosting", lambda h, b: "x-render-origin-server" in h or "onrender.com" in h.get("server", "").lower()),
    ("Vercel", "Hosting", lambda h, b: "x-vercel-id" in h or "vercel" in h.get("server", "").lower()),
    ("Netlify", "Hosting", lambda h, b: "x-nf-request-id" in h or "netlify" in h.get("server", "").lower()),
    ("Nginx", "Web Server", lambda h, b: "nginx" in h.get("server", "").lower()),
    ("FastAPI / Uvicorn", "Backend", lambda h, b: "uvicorn" in h.get("server", "").lower()),
    ("Next.js", "Frontend", lambda h, b: "__next_data__" in b or "/_next/static" in b or "next.js" in h.get("x-powered-by", "").lower()),
    ("React", "Frontend", lambda h, b: "react-root" in b or "data-reactroot" in b or "react.production" in b),
    ("Vue.js", "Frontend", lambda h, b: "data-v-" in b or "vue.global" in b or "__nuxt__" in b),
    ("WordPress", "CMS", lambda h, b: "/wp-content/" in b or "/wp-includes/" in b),
    ("Shopify", "Ecommerce", lambda h, b: "cdn.shopify.com" in b or "x-shopify-stage" in h),
    ("Stripe", "Payments", lambda h, b: "js.stripe.com" in b),
    ("PayPal", "Payments", lambda h, b: "paypal.com/sdk/js" in b),
    ("Tailwind CSS", "CSS", lambda h, b: "tailwindcss" in b),
    ("Google Analytics", "Analytics", lambda h, b: "googletagmanager.com" in b or "gtag(" in b),
]


def detect_technologies(url: str | None = None, html: str | None = None) -> dict[str, Any]:
    headers: dict[str, str] = {}
    body = html or ""
    final_url = url
    if url:
        trace = fetch_url_trace(url, read_body=True)
        headers = trace["headers"]
        body = trace["body"]
        final_url = trace["final_url"]
    elif not body:
        raise ValueError("Provide either 'url' or 'html'.")

    low_body = body.lower()
    detected = [{"name": name, "category": cat} for name, cat, fn in TECH_RULES if fn(headers, low_body)]
    return {
        "url": final_url,
        "detected_count": len(detected),
        "technologies": detected,
    }
