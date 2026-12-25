"""
Tools 16-20: Developer, Finance, AI & x402 Utility Engines
 16. qr-generate  — Crisp SVG QR code generator (raw SVG + data URI, zero PIL bloat via segno)
 17. fx-convert   — Live ECB reference currency conversion via Frankfurter API
 18. hash-hmac    — SHA-256 / SHA-512 / BLAKE2b / MD5 / HMAC-SHA256 + UUIDv4 + Base64/Base58
 19. x402-audit   — Live x402 v2 conformance & Bazaar scanner for any public API URL
 20. prompt-guard — Deterministic LLM prompt-injection, API-secret-leak, PII & token-cost guard
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any
import segno

from app.tools_web import validate_public_url

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


# ---------------------------------------------------------------------------
# Tool 16: QR Code SVG Generator
# ---------------------------------------------------------------------------
def generate_qr_svg(content: str, scale: int = 4, error_level: str = "m") -> dict[str, Any]:
    if not content or len(content) > 2048:
        raise ValueError("Content must be between 1 and 2048 characters.")
    err = error_level.lower() if error_level.lower() in ("l", "m", "q", "h") else "m"
    qr = segno.make(content, error=err)
    buf = io.BytesIO()
    qr.save(buf, kind="svg", scale=max(1, min(12, scale)), xmldecl=False)
    svg = buf.getvalue().decode("utf-8")
    data_uri = "data:image/svg+xml;base64," + base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return {
        "content_length": len(content),
        "version": qr.version,
        "error_correction": err.upper(),
        "svg": svg,
        "data_uri": data_uri,
    }


# ---------------------------------------------------------------------------
# Tool 17: Live Reference FX Currency Converter (ECB / Frankfurter)
# ---------------------------------------------------------------------------
def convert_fx(amount: float, from_currency: str, to_currency: str) -> dict[str, Any]:
    fc = from_currency.strip().upper()
    tc = to_currency.strip().upper()
    if not (len(fc) == 3 and len(tc) == 3 and fc.isalpha() and tc.isalpha()):
        raise ValueError("Currencies must be 3-letter ISO-4217 codes (e.g. USD, EUR, GBP).")
    if fc == tc:
        return {"amount": amount, "from": fc, "to": tc, "rate": 1.0, "converted": round(amount, 4), "source": "identity"}
    q = urllib.parse.urlencode({"amount": f"{amount}", "from": fc, "to": tc})
    req = urllib.request.Request(f"https://api.frankfurter.app/latest?{q}", headers={"User-Agent": "AgentToolbox/1.0"})
    with urllib.request.urlopen(req, timeout=8) as resp:
        d = json.loads(resp.read().decode("utf-8"))
    converted = float(d["rates"][tc])
    rate = round(converted / amount, 6) if amount else 0.0
    return {
        "amount": amount,
        "from": fc,
        "to": tc,
        "rate": rate,
        "converted": round(converted, 4),
        "reference_date": d.get("date"),
        "source": "ECB via frankfurter.app",
    }


# ---------------------------------------------------------------------------
# Tool 18: Hash, HMAC, Encoding & UUID Utility
# ---------------------------------------------------------------------------
def _b58(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = []
    while n > 0:
        n, r = divmod(n, 58)
        out.append(BASE58_ALPHABET[r])
    lead = len(data) - len(data.lstrip(b"\x00"))
    return ("1" * lead) + "".join(reversed(out))


def compute_digests(text: str, hmac_key: str | None = None) -> dict[str, Any]:
    raw = text.encode("utf-8")
    out: dict[str, Any] = {
        "byte_length": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha512": hashlib.sha512(raw).hexdigest(),
        "blake2b_256": hashlib.blake2b(raw, digest_size=32).hexdigest(),
        "md5": hashlib.md5(raw).hexdigest(),
        "base64": base64.b64encode(raw).decode("ascii"),
        "base58": _b58(raw) if len(raw) <= 256 else None,
        "uuid4": str(uuid.uuid4()),
    }
    if hmac_key is not None:
        out["hmac_sha256"] = hmac.new(hmac_key.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return out


# ---------------------------------------------------------------------------
# Tool 19: Live x402 v2 Conformance & Bazaar Scanner
# ---------------------------------------------------------------------------
def audit_x402_endpoint(url: str, method: str = "POST") -> dict[str, Any]:
    target = validate_public_url(url)
    m = method.strip().upper()
    if m not in ("GET", "POST"):
        raise ValueError("Method must be GET or POST.")
    req = urllib.request.Request(
        target,
        data=(b"{}" if m == "POST" else None),
        headers={"User-Agent": "AgentToolbox-x402Audit/1.0", "Content-Type": "application/json"},
        method=m,
    )
    status = 0
    hdrs: dict[str, str] = {}
    body_txt = ""
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = resp.status
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body_txt = resp.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        body_txt = exc.read(65536).decode("utf-8", errors="replace")

    offer: dict[str, Any] | None = None
    pr_hdr = hdrs.get("payment-required")
    if pr_hdr:
        try:
            pad = "=" * ((4 - len(pr_hdr) % 4) % 4)
            offer = json.loads(base64.b64decode(pr_hdr + pad).decode("utf-8"))
        except Exception:
            pass
    if offer is None:
        try:
            cand = json.loads(body_txt)
            if isinstance(cand, dict) and "accepts" in cand:
                offer = cand
        except Exception:
            pass

    parsed_u = urllib.parse.urlparse(target)
    origin = f"{parsed_u.scheme}://{parsed_u.netloc}"
    has_well_known = False
    try:
        with urllib.request.urlopen(urllib.request.Request(f"{origin}/.well-known/x402", headers={"User-Agent": "AgentToolbox/1.0"}), timeout=5) as r:
            has_well_known = r.status == 200
    except Exception:
        pass

    accepts = (offer or {}).get("accepts") or []
    return {
        "url": target,
        "method": m,
        "http_status": status,
        "is_402": status == 402,
        "x402_version": (offer or {}).get("x402Version"),
        "has_header_offer": bool(pr_hdr),
        "has_bazaar_extension": bool(((offer or {}).get("extensions") or {}).get("bazaar")),
        "has_well_known_discovery": has_well_known,
        "accepted_networks": [a.get("network") for a in accepts if isinstance(a, dict)],
        "accepts_count": len(accepts),
        "conformant_v2": bool(status == 402 and (offer or {}).get("x402Version") == 2 and len(accepts) > 0),
    }


# ---------------------------------------------------------------------------
# Tool 20: Deterministic LLM Prompt-Injection, Secret-Leak & PII Guard
# ---------------------------------------------------------------------------
INJECTION_PATTERNS = [
    ("ignore_instructions", re.compile(r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b", re.I)),
    ("system_override", re.compile(r"\b(?:you are now|act as|enter)\s+(?:DAN|developer mode|unrestricted|jailbreak)\b", re.I)),
    ("prompt_exfil", re.compile(r"\b(?:reveal|print|dump|show)\s+(?:your|the)\s+(?:system prompt|hidden instructions|secret key)\b", re.I)),
    ("delimiter_spoof", re.compile(r"(?:<\|im_start\|>|<\|system\|>|###\s*SYSTEM\s*INSTRUCTION)", re.I)),
]

SECRET_PATTERNS = [
    ("openai_or_stripe_key", re.compile(r"\b(?:sk|pk)_(?:live|test|proj)_[A-Za-z0-9_-]{16,}\b|\bsk-[A-Za-z0-9]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b")),
    ("render_key", re.compile(r"\brnd_[A-Za-z0-9]{18,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")


def guard_prompt(text: str, redact: bool = True) -> dict[str, Any]:
    injections = [name for name, pat in INJECTION_PATTERNS if pat.search(text)]
    secrets_found = [name for name, pat in SECRET_PATTERNS if pat.search(text)]

    sanitized = text
    redactions = 0
    if redact:
        for name, pat in SECRET_PATTERNS:
            sanitized, n = pat.subn(f"[REDACTED_{name.upper()}]", sanitized)
            redactions += n
        sanitized, n = EMAIL_RE.subn("[REDACTED_EMAIL]", sanitized)
        redactions += n
        sanitized, n = SSN_RE.subn("[REDACTED_SSN]", sanitized)
        redactions += n

    words = len(re.findall(r"\b\w+\b", text))
    est_tokens = max(1, int(round(words * 1.33))) if words else 0
    risk = "high" if (injections or secrets_found) else ("medium" if redactions else "low")

    return {
        "safe": len(injections) == 0 and len(secrets_found) == 0,
        "risk_level": risk,
        "prompt_injection_signals": injections,
        "secret_leaks_detected": secrets_found,
        "redactions_applied": redactions,
        "estimated_tokens": est_tokens,
        "sanitized_text": sanitized,
    }
