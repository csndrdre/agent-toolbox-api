"""
Tools 11-15: Email, DNS, Package Security, JWT & VIN Verification
 11. email-verify       — Syntax, disposable-domain check, typo fix, role flag + live DoH MX lookup
 12. domain-mail-config — Live MX, SPF, and DMARC deliverability audit (0-100 score) via DoH
 13. pkg-vulns          — Live CVE vulnerability lookup via Google OSV.dev API (PyPI/npm/Go/crates/Maven)
 14. jwt-inspect        — Decode JWT header/claims, expiry/algorithm security audit, optional HS256 verify
 15. vin-decode         — ISO 3779 VIN check-digit verification, model year, region & WMI manufacturer
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import urllib.parse
import urllib.request
from typing import Any

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}$")

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "tempmail.com", "temp-mail.org", "10minutemail.com",
    "yopmail.com", "throwawaymail.com", "sharklasers.com", "getnada.com", "maildrop.cc",
    "trashmail.com", "dispostable.com", "fakeinbox.com", "burnermail.io", "mohmal.com",
}

ROLE_PREFIXES = {"admin", "support", "info", "sales", "billing", "noreply", "no-reply", "contact", "help", "hello", "security", "postmaster"}

TYPO_DOMAINS = {
    "gmial.com": "gmail.com", "gmal.com": "gmail.com", "gamil.com": "gmail.com", "gmail.co": "gmail.com",
    "hotmial.com": "hotmail.com", "outlok.com": "outlook.com", "yaho.com": "yahoo.com", "icloud.co": "icloud.com",
}


def doh_query(domain: str, rtype: str) -> list[str]:
    """Query Cloudflare DNS-over-HTTPS (works on every cloud host with zero extra DNS packages)."""
    q = urllib.parse.urlencode({"name": domain, "type": rtype})
    req = urllib.request.Request(
        f"https://cloudflare-dns.com/dns-query?{q}",
        headers={"Accept": "application/dns-json", "User-Agent": "AgentToolbox/1.0"},
    )
    with urllib.request.urlopen(req, timeout=6) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return [str(a.get("data", "")).strip('"') for a in (data.get("Answer") or []) if a.get("data")]


# ---------------------------------------------------------------------------
# Tool 11: Email Verification & Deliverability Hygiene
# ---------------------------------------------------------------------------
def verify_email(email: str, check_mx: bool = True) -> dict[str, Any]:
    e = email.strip()
    valid_syntax = bool(EMAIL_RE.match(e))
    if not valid_syntax:
        return {"email": e, "valid_syntax": False, "deliverable_likely": False, "reason": "Invalid email syntax."}
    local, domain = e.rsplit("@", 1)
    domain_l = domain.lower()
    disposable = domain_l in DISPOSABLE_DOMAINS
    is_role = local.lower() in ROLE_PREFIXES
    suggestion = f"{local}@{TYPO_DOMAINS[domain_l]}" if domain_l in TYPO_DOMAINS else None

    mx_records: list[str] = []
    if check_mx:
        try:
            mx_records = doh_query(domain_l, "MX")
        except Exception:
            mx_records = []

    deliverable = valid_syntax and (not disposable) and (bool(mx_records) if check_mx else True)
    return {
        "email": e,
        "valid_syntax": valid_syntax,
        "domain": domain_l,
        "is_disposable": disposable,
        "is_role_account": is_role,
        "did_you_mean": suggestion,
        "has_mx": bool(mx_records),
        "mx_records": mx_records[:5],
        "deliverable_likely": deliverable,
    }


# ---------------------------------------------------------------------------
# Tool 12: Domain Email Configuration Audit (MX + SPF + DMARC)
# ---------------------------------------------------------------------------
def check_domain_mail_config(domain: str) -> dict[str, Any]:
    d = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,24}", d):
        raise ValueError(f"Invalid domain name: '{domain}'")
    mx = doh_query(d, "MX")
    txts = doh_query(d, "TXT")
    dmarc_txts = doh_query(f"_dmarc.{d}", "TXT")

    spf = next((t for t in txts if t.lower().startswith("v=spf1")), None)
    dmarc = next((t for t in dmarc_txts if t.lower().startswith("v=dmarc1")), None)

    score = 0
    recs: list[str] = []
    if mx:
        score += 35
    else:
        recs.append("Add MX records to receive email.")
    if spf:
        score += 35 if ("-all" in spf or "~all" in spf) else 20
        if "+all" in spf:
            recs.append("SPF uses '+all' (allows anyone to spoof your domain) — change to '~all' or '-all'.")
    else:
        recs.append("Publish a v=spf1 TXT record.")
    if dmarc:
        score += 30 if ("p=reject" in dmarc.lower() or "p=quarantine" in dmarc.lower()) else 18
        if "p=none" in dmarc.lower():
            recs.append("DMARC policy is p=none (monitoring only) — upgrade to p=quarantine or p=reject.")
    else:
        recs.append("Publish a _dmarc TXT record (v=DMARC1; p=quarantine; ...).")

    return {
        "domain": d,
        "score": score,
        "mx_records": mx[:6],
        "spf_record": spf,
        "dmarc_record": dmarc,
        "recommendations": recs,
    }


# ---------------------------------------------------------------------------
# Tool 13: Open-Source Package Vulnerability Scanner (Google OSV.dev)
# ---------------------------------------------------------------------------
ECOSYSTEM_MAP = {
    "pypi": "PyPI", "python": "PyPI",
    "npm": "npm", "js": "npm", "javascript": "npm",
    "go": "Go", "golang": "Go",
    "crates": "crates.io", "crates.io": "crates.io", "rust": "crates.io",
    "maven": "Maven", "rubygems": "RubyGems", "nuget": "NuGet",
}


def check_package_vulns(package: str, ecosystem: str = "PyPI", version: str | None = None) -> dict[str, Any]:
    eco = ECOSYSTEM_MAP.get(ecosystem.strip().lower(), ecosystem.strip())
    payload: dict[str, Any] = {"package": {"name": package.strip(), "ecosystem": eco}}
    if version:
        payload["version"] = version.strip()
    req = urllib.request.Request(
        "https://api.osv.dev/v1/query",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "AgentToolbox/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    vulns_out = []
    for v in (data.get("vulns") or [])[:20]:
        fixed_vers: list[str] = []
        for aff in v.get("affected") or []:
            for rng in aff.get("ranges") or []:
                for ev in rng.get("events") or []:
                    if ev.get("fixed"):
                        fixed_vers.append(str(ev["fixed"]))
        vulns_out.append({
            "id": v.get("id"),
            "aliases": (v.get("aliases") or [])[:4],
            "summary": (v.get("summary") or "")[:180],
            "fixed_versions": sorted(set(fixed_vers))[:5],
        })

    return {
        "package": package.strip(),
        "ecosystem": eco,
        "version": version,
        "vulnerable": len(vulns_out) > 0,
        "vulnerability_count": len(vulns_out),
        "vulnerabilities": vulns_out,
    }


# ---------------------------------------------------------------------------
# Tool 14: JWT Decoder & Security Inspector
# ---------------------------------------------------------------------------
def _b64u_dec(seg: str) -> bytes:
    pad = "=" * ((4 - len(seg) % 4) % 4)
    return base64.urlsafe_b64decode((seg + pad).encode("ascii"))


def inspect_jwt(token: str, hs256_secret: str | None = None) -> dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT: expected 3 dot-separated segments.")
    header = json.loads(_b64u_dec(parts[0]).decode("utf-8"))
    payload = json.loads(_b64u_dec(parts[1]).decode("utf-8"))

    now = int(time.time())
    alg = str(header.get("alg", ""))
    warnings: list[str] = []
    if alg.lower() == "none" or not alg:
        warnings.append("CRITICAL: JWT uses 'none' / missing algorithm.")
    exp = payload.get("exp")
    expired = isinstance(exp, (int, float)) and exp < now
    if expired:
        warnings.append("Token is expired (exp < now).")
    nbf = payload.get("nbf")
    not_yet_valid = isinstance(nbf, (int, float)) and nbf > now
    if not_yet_valid:
        warnings.append("Token is not yet valid (nbf > now).")

    sig_verified: bool | None = None
    if hs256_secret is not None:
        if alg != "HS256":
            warnings.append(f"Signature check skipped: alg is '{alg}', not HS256.")
        else:
            expected = base64.urlsafe_b64encode(
                hmac.new(hs256_secret.encode("utf-8"), f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
            ).rstrip(b"=").decode("ascii")
            sig_verified = hmac.compare_digest(parts[2], expected)
            if not sig_verified:
                warnings.append("HS256 signature verification FAILED.")

    return {
        "header": header,
        "payload": payload,
        "algorithm": alg,
        "expired": expired,
        "not_yet_valid": not_yet_valid,
        "signature_verified": sig_verified,
        "security_warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Tool 15: ISO 3779 VIN Check-Digit & Structure Decoder
# ---------------------------------------------------------------------------
VIN_TRANSLIT = {
    "A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6, "G": 7, "H": 8,
    "J": 1, "K": 2, "L": 3, "M": 4, "N": 5, "P": 7, "R": 9,
    "S": 2, "T": 3, "U": 4, "V": 5, "W": 6, "X": 7, "Y": 8, "Z": 9,
}
VIN_WEIGHTS = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]
YEAR_CODES = "ABCDEFGHJKLMNPRSTVWXY123456789"
REGION_MAP = {
    "1": "United States", "4": "United States", "5": "United States", "2": "Canada", "3": "Mexico",
    "J": "Japan", "K": "South Korea", "L": "China", "S": "United Kingdom", "W": "Germany",
    "V": "France/Spain", "Z": "Italy", "Y": "Sweden/Finland", "6": "Australia",
}


def decode_vin(vin: str) -> dict[str, Any]:
    v = vin.strip().upper()
    if len(v) != 17 or any(ch in "IOQ" for ch in v) or not v.isalnum():
        raise ValueError("Invalid VIN: must be 17 alphanumeric characters (excluding I, O, Q).")

    total = 0
    for idx, ch in enumerate(v):
        val = int(ch) if ch.isdigit() else VIN_TRANSLIT[ch]
        total += val * VIN_WEIGHTS[idx]
    rem = total % 11
    expected_check = "X" if rem == 10 else str(rem)
    check_valid = v[8] == expected_check

    year_ch = v[9]
    possible_years: list[int] = []
    if year_ch in YEAR_CODES:
        pos = YEAR_CODES.index(year_ch)
        possible_years = [1980 + pos, 2010 + pos]

    return {
        "vin": v,
        "valid_check_digit": check_valid,
        "expected_check_digit": expected_check,
        "wmi": v[:3],
        "vds": v[3:9],
        "vis": v[9:],
        "region": REGION_MAP.get(v[0], "Other/International"),
        "possible_model_years": [y for y in possible_years if y <= 2030],
        "plant_code": v[10],
        "serial_number": v[11:],
    }
