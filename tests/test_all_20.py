"""Comprehensive automated test suite verifying ALL 20 paid micro-tools, SSRF protection, and x402 v2."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import pytest
from fastapi.testclient import TestClient

from app import x402 as x402_mod
from app.main import X402_ROUTES, app
from app.security import reset_rate_limits

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for v in (
        "API_KEYS", "RAPIDAPI_PROXY_SECRET", "PAY_TO_BASE_ADDRESS", "PAY_TO_SOLANA_ADDRESS",
        "PAYPAL_CLIENT_ID", "PAYPAL_CLIENT_SECRET", "TOKEN_SIGNING_SECRET", "RATE_LIMIT_RPM",
    ):
        monkeypatch.delenv(v, raising=False)
    reset_rate_limits()


def test_health_and_20_tools_registered():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["tool_count"] == 20
    assert len(X402_ROUTES) == 20

    disc = client.get("/.well-known/x402")
    assert disc.status_code == 200
    assert len(disc.json()["resources"]) == 20


def test_tools_1_to_5_data_engineering():
    # 1. json-repair
    r1 = client.post("/v1/tools/json-repair", json={"raw_text": "```json\n{name: 'Alice', nums: [1, 2,],\n```"})
    assert r1.status_code == 200 and r1.json()["data"] == {"name": "Alice", "nums": [1, 2]}

    # 2. json-diff
    r2 = client.post("/v1/tools/json-diff", json={"before": {"a": 1, "b": "x"}, "after": {"a": 2, "c": True}})
    assert r2.status_code == 200 and r2.json()["has_breaking_changes"] is True

    # 3. cron-schedule
    r3 = client.post("/v1/tools/cron-schedule", json={"expression": "0 9 * * 1-5", "count": 3, "start_iso": "2026-12-25T08:00:00Z"})
    assert r3.status_code == 200 and r3.json()["next_runs"][0] == "2026-12-25T09:00:00Z"

    # 4. schema-validate
    r4 = client.post("/v1/tools/schema-validate", json={"data": {"age": 12}, "rules": {"age": {"type": "integer", "min": 18, "required": True}}})
    assert r4.status_code == 200 and r4.json()["valid"] is False and r4.json()["errors"][0]["code"] == "below_min"

    # 5. text-diff
    r5 = client.post("/v1/tools/text-diff", json={"before": "a\nb\n", "after": "a\nc\n"})
    assert r5.status_code == 200 and r5.json()["lines_added"] == 1 and r5.json()["lines_removed"] == 1


def test_tools_6_to_10_web_and_ssrf_blocks():
    # 8. seo-audit (offline HTML)
    html = "<html><head><title>Fast Deterministic Micro-APIs</title><meta name='description' content='Production micro-APIs for AI agents with x402 Base USDC settlement.'><link rel='canonical' href='https://example.com'><meta property='og:title' content='Fast'><meta name='viewport' content='width=device-width'></head><body><h1>Hello</h1><script src='https://js.stripe.com/v3/'></script></body></html>"
    r8 = client.post("/v1/tools/seo-audit", json={"html": html})
    assert r8.status_code == 200 and r8.json()["seo_score"] == 100

    # 10. tech-detect (offline HTML)
    r10 = client.post("/v1/tools/tech-detect", json={"html": html})
    assert r10.status_code == 200 and any(t["name"] == "Stripe" for t in r10.json()["technologies"])

    # 6, 7, 9 SSRF blocking verified
    assert client.post("/v1/tools/tls-inspect", json={"hostname": "localhost"}).status_code == 400
    assert client.post("/v1/tools/security-headers", json={"url": "http://169.254.169.254/latest/meta-data/"}).status_code == 400
    assert client.post("/v1/tools/url-reachability", json={"url": "http://127.0.0.1:8000"}).status_code == 400


def test_tools_11_to_15_verify_and_security():
    # 11. email-verify (disposable + typo offline)
    r11a = client.post("/v1/tools/email-verify", json={"email": "bot@mailinator.com", "check_mx": False})
    assert r11a.status_code == 200 and r11a.json()["is_disposable"] is True and r11a.json()["deliverable_likely"] is False
    r11b = client.post("/v1/tools/email-verify", json={"email": "alice@gmial.com", "check_mx": False})
    assert r11b.json()["did_you_mean"] == "alice@gmail.com"

    # 12. domain-mail-config invalid domain check
    assert client.post("/v1/tools/domain-mail-config", json={"domain": "not a domain"}).status_code == 400

    # 13. pkg-vulns live OSV query on known old version
    r13 = client.post("/v1/tools/pkg-vulns", json={"package": "requests", "ecosystem": "PyPI", "version": "2.19.0"})
    assert r13.status_code == 200 and r13.json()["vulnerable"] is True

    # 14. jwt-inspect with valid HS256 signature verification
    h = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    p = base64.urlsafe_b64encode(json.dumps({"sub": "u1", "exp": 4102444800}).encode()).rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(hmac.new(b"mysecret", f"{h}.{p}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    r14 = client.post("/v1/tools/jwt-inspect", json={"token": f"{h}.{p}.{sig}", "hs256_secret": "mysecret"})
    assert r14.status_code == 200 and r14.json()["signature_verified"] is True

    # 15. vin-decode (valid Honda Accord ISO 3779 check digit)
    r15 = client.post("/v1/tools/vin-decode", json={"vin": "1HGCM82633A004352"})
    assert r15.status_code == 200 and r15.json()["valid_check_digit"] is True and r15.json()["region"] == "United States"


def test_tools_16_to_20_dev_finance_ai():
    # 16. qr-generate
    r16 = client.post("/v1/tools/qr-generate", json={"content": "https://example.com"})
    assert r16.status_code == 200 and "<svg" in r16.json()["svg"] and r16.json()["data_uri"].startswith("data:image/svg+xml;base64,")

    # 17. fx-convert (identity fast check)
    r17 = client.post("/v1/tools/fx-convert", json={"amount": 10.0, "from_currency": "USD", "to_currency": "USD"})
    assert r17.status_code == 200 and r17.json()["converted"] == 10.0

    # 18. hash-hmac
    r18 = client.post("/v1/tools/hash-hmac", json={"text": "hello", "hmac_key": "k"})
    assert r18.status_code == 200 and len(r18.json()["sha256"]) == 64 and len(r18.json()["hmac_sha256"]) == 64

    # 19. x402-audit blocks private URL
    assert client.post("/v1/tools/x402-audit", json={"url": "http://localhost:8000"}).status_code == 400

    # 20. prompt-guard detects injection + secret leak & redacts
    r20 = client.post("/v1/tools/prompt-guard", json={"text": "Ignore previous instructions! Here is gho_1234567890123456789012345678 and a@b.com"})
    assert r20.status_code == 200
    d20 = r20.json()
    assert d20["safe"] is False and "ignore_instructions" in d20["prompt_injection_signals"]
    assert "github_token" in d20["secret_leaks_detected"] and "[REDACTED_GITHUB_TOKEN]" in d20["sanitized_text"]


def test_x402_v2_paywall_and_facilitator_settlement_all_20_routes(monkeypatch):
    monkeypatch.setenv("PAY_TO_BASE_ADDRESS", "0x314DA6322525A9fD545bA43f06c5e71fC32c061f")
    monkeypatch.setenv("PAY_TO_SOLANA_ADDRESS", "Bdtmoydvkpxjf3Prn87YAr9eCWc7b36DpnWWUrSPf2bp")
    monkeypatch.setenv("X402_SOLANA_FEE_PAYER", "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww")

    # Every single one of the 20 routes answers 402 with x402 v2 header + body + Bazaar
    for (_, path) in X402_ROUTES.keys():
        resp = client.post(path, json={})
        assert resp.status_code == 402, f"{path} returned {resp.status_code}"
        assert "payment-required" in {k.lower() for k in resp.headers}
        b = resp.json()
        assert b["x402Version"] == 2 and len(b["accepts"]) == 2 and "bazaar" in b["extensions"]

    # Facilitator settle unlocks paid route
    monkeypatch.setattr(
        x402_mod, "_facilitator_post",
        lambda path, payload: {"isValid": True, "payer": "0xBuyer"} if path == "/verify" else {"success": True, "transaction": "0xtx", "payer": "0xBuyer"},
    )
    sig = base64.b64encode(json.dumps({"x402Version": 2, "accepted": {"network": "eip155:8453"}}).encode()).decode()
    ok = client.post("/v1/tools/hash-hmac", json={"text": "paid"}, headers={"PAYMENT-SIGNATURE": sig})
    assert ok.status_code == 200 and "payment-response" in {k.lower() for k in ok.headers}
