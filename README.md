# PkgGuard MCP

**[Prepare a request to check a package’s declared license](https://m1vj.github.io/agentic-proof-web/tools/#pkgguard)** in the free input builder. Copy the JSON into [PkgGuard on Apify](https://apify.com/m1vj/pkgguard-mcp) to run it for $0.005 per package audit. Confirm current pricing before starting.

Deterministic supply-chain security, OSV vulnerability, SPDX license policy, and typosquatting audit server for npm, PyPI, and Cargo. Runs as an MCP `2025-03-26` server (Streamable HTTP and stdio), OpenAPI `3.0.2` REST API (RapidAPI-ready), Cloudflare Worker, Apify Standby Pay-Per-Event Actor, and standalone CLI.

Every audit emits a canonical SHA-256 hashed `pkgguard_receipt_v1` JSON receipt with explicit `not_tested[]` boundaries and baseline diffing (`new`, `open`, `resolved`).

Zero headless browsers. Zero residential proxies. Zero LLM calls. `packages/core` uses Web-standard `fetch` and `crypto.subtle` only and queries five official free REST APIs (`api.osv.dev`, `api.deps.dev`, `registry.npmjs.org`, `pypi.org`, `crates.io`).

## Receipt Format (`pkgguard_receipt_v1`)

Every tool returns a canonical receipt whose `receipt_sha256` is the SHA-256 hex digest of the lexicographically key-sorted JSON payload (excluding `receipt_sha256` itself):

```json
{
  "schema_version": "pkgguard_receipt_v1",
  "tool": "audit_package",
  "timestamp_utc": "2026-12-08T00:00:00.000Z",
  "target_hash": "<64-hex sha256>",
  "status": "pass",
  "summary": "Audit passed for npm:zod@3.24.1: 0 OSV advisory(ies), license MIT, 0 warning(s).",
  "data": { "...": "..." },
  "findings": [],
  "diff_vs_baseline": null,
  "not_tested": [
    {
      "item": "Package tarball source code & install scripts",
      "reason": "Deterministic metadata, OSV advisory, deps.dev, and typosquatting audit only; archive contents and postinstall scripts are not executed or scanned."
    }
  ],
  "receipt_sha256": "<64-hex sha256>"
}
```

Pass either `baseline_finding_ids: string[]` or a prior `baseline_receipt` object to populate `diff_vs_baseline` with `{ new, open, resolved }`. Without a baseline, `diff_vs_baseline` is always `null`.

## Tools and Pricing

| Tool | Apify PPE Event | Unit Price (USD) | Worker Free Demo | Scope & Bounds |
|---|---|---:|---|---|
| `audit_package` | `package-audit` | `$0.005` | Paid when gate active | Single `npm`/`pypi`/`cargo` package: OSV CVEs/GHSAs + fixed versions, SPDX license & copyleft flags, deprecated/yanked status, latest version & age, bundled top-200 typosquatting check, OpenSSF Scorecard |
| `audit_manifest_sbom` | `sbom-audit` | `$0.015` | Paid when gate active | Parses `package.json`, `requirements.txt`, or `Cargo.toml` (`<= 100` dependencies), single batched `api.osv.dev/v1/querybatch` check, bounded SPDX `deny_licenses` policy check, `diff_vs_baseline` |
| `check_osv_vulnerabilities` | `osv-batch-check` | `$0.005` | `<= 3` packages | Direct `api.osv.dev/v1/querybatch` lookup for `1..100` `{ ecosystem, name, version }` tuples with severity counts and upgrade targets |
| `compare_package_health` | `package-compare` | `$0.010` | Paid when gate active | Side-by-side comparison of `2..5` candidate packages on vulnerabilities, license policy, release recency, deprecation/yanked status, typosquatting, and OpenSSF Scorecard |

## Upstream Allowlist, Bounds, and Zero-Charge Errors

All package-data network calls pass through `packages/core/src/upstream.ts`:

- **Strict package-data upstream host allowlist**: HTTPS (port 443, no URL credentials) ONLY to `api.osv.dev`, `api.deps.dev`, `registry.npmjs.org`, `pypi.org`, and `crates.io`. User-supplied URLs are never accepted or fetched. Redirects are handled manually (`redirect: "manual"`, max 3 hops) and re-checked against the same allowlist; any off-allowlist host fails closed with HTTP `403` (`UpstreamBlockedError`). This 5-host allowlist governs package-data upstreams only and is separate from the optional operator-configured `PKGGUARD_X402_FACILITATOR_URL` used by the Cloudflare Worker payment gate for x402 `/verify` and `/settle`.
- **Polite client behavior**: Every package-data upstream request sends `User-Agent: PkgGuard-MCP/1.0 (+https://github.com/M1Vj/pkgguard-mcp)`, uses npm's single-version endpoint or abbreviated `Accept: application/vnd.npm.install-v1+json` metadata (with automatic `/latest` + `api.deps.dev` fallback), enforces a single request deadline across retries and streaming, caps upstream responses at `4 MiB`, and performs bounded retry/backoff on HTTP `429` and `503`.
- **Zero billing on validation or upstream failures**:
  - `InvalidInputError` (`400`): Malformed inputs, unknown fields, invalid package names, `> 100` manifest/batch entries, or `< 2` / `> 5` comparison candidates are validated before the payment gate and upstream calls, returning HTTP `400` with zero charges or x402 `/verify`/`/settle` calls.
  - `OperationalFetchError` (`502` / `504`): Upstream outages, timeouts, oversize payloads, malformed upstream JSON/batch shapes, or exhausted `429`/`503` retries fail unbilled. Legitimate registry `404` responses (hallucinated or unpublished package names) emit normal `pkgguard_receipt_v1` findings (`PACKAGE_NOT_FOUND` / `VERSION_NOT_FOUND`).

## Quick Start

### Install and Verify

```bash
bun install
bun run typecheck
bun test
```

### CLI

```bash
# Audit a single package
bun apps/cli/src/cli.ts audit package --json '{"ecosystem":"npm","name":"zod","version":"3.24.1"}' --pretty

# Audit a manifest SBOM with license deny policy and baseline diff
bun apps/cli/src/cli.ts audit sbom --input sbom-request.json --baseline prior-receipt.json --pretty

# Print the OpenAPI 3.0.2 schema
bun apps/cli/src/cli.ts openapi

# Run as a stdio MCP server (JSON-RPC 2.0 single requests, notifications, and batch arrays)
bun apps/cli/src/cli.ts mcp-stdio
```

Exit codes: `0` on `pass`, `1` on `fail` or `partial`, `2` on invalid input, usage, allowlist block, or operational fetch error.

### Cloudflare Worker (`apps/worker`)

Routes:
- `GET /` and `GET /health`: service health and pricing catalog
- `GET /openapi.json`: OpenAPI `3.0.2` specification (ready for RapidAPI import; includes `403` error responses)
- `GET /.well-known/mcp.json`: MCP Streamable HTTP discovery manifest
- `POST /mcp`: Streamable HTTP MCP `2025-03-26` JSON-RPC 2.0 endpoint (`GET /mcp` returns `405 Method Not Allowed` with `Allow: POST`; ID-less notifications return `202 Accepted` with empty body; batch arrays capped at `<= 10` requests, rejecting `> 10` with HTTP `400`; validates any non-null `Origin` header and enforces `PKGGUARD_ALLOWED_ORIGINS` when configured, rejecting invalid/disallowed origins with HTTP `403`)
- `POST /v1/:tool`: direct REST endpoint (`audit_package`, `audit_manifest_sbom`, `check_osv_vulnerabilities`, `compare_package_health`); validates input schema (`400`) before payment gating (`401`/`402`)

Payment gate and HTTP security environment variables:
- `PKGGUARD_PAYMENT_MODE`: `disabled | api_key | x402 | hybrid` (unrecognized values fail closed as `hybrid`)
- `PKGGUARD_API_KEYS_SHA256`: comma-separated SHA-256 hex digests matching `Authorization: Bearer <key>`, `X-API-Key`, or `X-RapidAPI-Proxy-Secret`
- `PKGGUARD_X402_PAY_TO`, `PKGGUARD_X402_NETWORK` (default `eip155:8453`), `PKGGUARD_X402_ASSET` (default Base USDC), `PKGGUARD_X402_FACILITATOR_URL` (separate from the 5-host package-data allowlist)
- `PKGGUARD_ALLOWED_ORIGINS`: optional comma-separated allowlist of exact `http(s)://host[:port]` browser origins permitted on `POST /mcp` (non-browser callers with no `Origin` header are always allowed; malformed or `null` `Origin` headers are always rejected with `403`)

### Apify Standby Actor (`apps/apify-actor`)

Configured with `usesStandbyMode: true`, `"webServerMcpPath": "/mcp"`, pinned `apify@3.8.0` via `bun.lock` (`bun install --frozen-lockfile --production`), and pay-per-event pricing in `apps/apify-actor/.actor/pay_per_event.json`.

- Charges `Actor.charge({ eventName, count: 1, requestId })` (forwarding `apify-request-id` / `x-actor-request-id` in multi-tenant Standby mode when present) only after tool completion; fails closed with `402` if the charge result is missing, `chargedCount` is missing/non-finite, or `chargedCount < count`.
- Single-run failures call `Actor.fail(message)` without calling `Actor.exit()`; `Actor.exit()` runs only on success.
- Mode detection checks `PKGGUARD_ACTOR_MODE` (`standby` | `single-run`), then `APIFY_META_ORIGIN`, then `ACTOR_STANDBY_PORT` / `ACTOR_WEB_SERVER_PORT`. Local offline dev without the Apify SDK requires `PKGGUARD_APIFY_OFFLINE_DEV=1`.

### Container (`Dockerfile`) & MCP Registry (`server.json`)

Metadata is defined in `server.json` (`io.github.M1Vj/pkgguard-mcp`) and root `Dockerfile` (both Dockerfiles include `LICENSE`). Before the first Official MCP Registry publish, set the GHCR package (`ghcr.io/m1vj/pkgguard-mcp`) visibility to **Public** in GitHub Packages so registry verification and pullers can fetch the OCI manifest unauthenticated:

```bash
docker run --rm -i ghcr.io/m1vj/pkgguard-mcp:1.0.0
```

## Repository Layout

- `packages/core/`: Pure Web-standard TypeScript audit engine, strict package-data upstream allowlist client, OSV/deps.dev/registry clients, manifest parsers, recursive-descent SPDX license evaluator, bundled top-200 typosquatting detector, canonical receipts, MCP handler, and OpenAPI `3.0.2` generator
- `apps/worker/`: Cloudflare Worker HTTP/MCP/OpenAPI adapter with fail-closed x402 v2 and API-key / RapidAPI payment gate
- `apps/apify-actor/`: Apify Standby and single-run Pay-Per-Event Actor wrapper and frozen-lockfile Dockerfile
- `apps/cli/`: Executable CLI and stdio MCP bridge
- `test/`: Unit, integration, allowlist, typosquatting, SBOM, OSV batch, comparison, OpenAPI `3.0.2`, MCP 2025-03-26, Worker x402, Apify PPE, and CLI test suites

## License

MIT. Copyright (c) 2026 Vj Mabansag.
