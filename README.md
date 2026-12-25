# Agent Toolbox — 20-in-1 Developer & AI-Agent Micro-API Suite

20 deterministic, SSRF-hardened developer and AI-agent micro-tools in a single fast (~35 MB RAM) FastAPI service with **official x402 v2 + Bazaar discovery** ($0.01 USDC/call on Base Mainnet & Solana Mainnet), autonomous Base Mainnet USDC instant API passes ($1 Starter / $10 Pro), $10 PayPal Checkout, and OpenAPI 3.1 (`x-payment-info`) for RapidAPI & vAPI Call.

## All 20 Paid Endpoints ($0.01 USDC/call via x402 v2)
1. `POST /v1/tools/json-repair` — Repair broken LLM JSON (fences, trailing commas, single quotes, unclosed braces)
2. `POST /v1/tools/json-diff` — Deep structural JSON diff, RFC-6902 patch & breaking-change flags
3. `POST /v1/tools/cron-schedule` — Parse 5-field cron & compute next N exact UTC run timestamps
4. `POST /v1/tools/schema-validate` — Declarative JSON contract validator with per-field error codes
5. `POST /v1/tools/text-diff` — Unified diff, similarity ratio & added/removed line counts
6. `POST /v1/tools/tls-inspect` — Live SSL/TLS certificate expiry, issuer, SANs & cipher audit
7. `POST /v1/tools/security-headers` — HTTP security headers A–F grade (HSTS, CSP, X-Frame-Options, etc.)
8. `POST /v1/tools/seo-audit` — Page/HTML SEO score (0–100), meta/title/H1/OG/alt audit
9. `POST /v1/tools/url-reachability` — Live HTTP status, full redirect chain & latency ms
10. `POST /v1/tools/tech-detect` — Detect CDN, hosting, web server, framework, CMS & payment SDKs
11. `POST /v1/tools/email-verify` — Syntax, disposable-domain check, typo fix, role flag & live MX via DoH
12. `POST /v1/tools/domain-mail-config` — Live MX, SPF & DMARC deliverability score (0–100)
13. `POST /v1/tools/pkg-vulns` — Live CVE vulnerability lookup via Google OSV.dev (PyPI/npm/Go/crates/Maven)
14. `POST /v1/tools/jwt-inspect` — JWT header/claim decoder, expiry/alg audit & optional HS256 verification
15. `POST /v1/tools/vin-decode` — ISO 3779 VIN check-digit validation, WMI region & model year decoder
16. `POST /v1/tools/qr-generate` — Pure-SVG QR code generator + data URI
17. `POST /v1/tools/fx-convert` — Live ECB reference FX conversion via Frankfurter
18. `POST /v1/tools/hash-hmac` — SHA-256, SHA-512, BLAKE2b, MD5, HMAC-SHA256, Base64/58 & UUIDv4
19. `POST /v1/tools/x402-audit` — Live x402 v2 conformance & Bazaar scanner for any public API URL
20. `POST /v1/tools/prompt-guard` — Deterministic prompt-injection, API-secret-leak, PII & token-count guard

## License
MIT
