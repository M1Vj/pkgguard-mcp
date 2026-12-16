# PkgGuard MCP

PkgGuard audits npm, PyPI and Cargo packages before you install them. It checks known vulnerabilities, license policy, deprecation or yanked status, release age and lookalike names, then returns a JSON receipt with a SHA-256 digest, findings with remediation text, and a `not_tested` list of what the audit did not cover.

Use it to vet dependencies an AI coding agent suggests, gate a pull request on a manifest, or compare candidate libraries. No LLM, no browser, no scraping. Data comes from five official sources: `api.osv.dev`, `api.deps.dev`, `registry.npmjs.org`, `pypi.org` and `crates.io`.

## Tools

| Tool | What it does | Bounds |
|---|---|---|
| `audit_package` | One package: OSV advisories with fixed versions, SPDX license and copyleft category, deprecated or yanked status, latest version and age, typosquatting similarity against the 200 most popular names in its ecosystem, and OpenSSF Scorecard. | `ecosystem` is `npm`, `pypi` or `cargo`. `version` defaults to the latest stable release. |
| `audit_manifest_sbom` | Parses a `package.json`, `requirements.txt` or `Cargo.toml`, runs one batched OSV query and checks licenses against your deny list. | Up to 100 dependencies. Dev dependencies included unless `include_dev_dependencies` is `false`. |
| `check_osv_vulnerabilities` | Batch OSV lookup for exact `{ ecosystem, name, version }` tuples, with severity counts and recommended upgrade versions. | 1 to 100 tuples. |
| `compare_package_health` | Ranks candidates side by side on vulnerabilities, license fit, release recency, deprecation, typosquatting and Scorecard. | 2 to 5 packages. |

Shared options:

- `fail_on_severity`: lowest OSV severity that counts as an error finding. `critical`, `high` (default), `medium` or `low`.
- `deny_licenses`: up to 50 SPDX identifiers to flag, such as `["GPL-3.0", "AGPL-3.0"]`.
- `baseline_finding_ids` or `baseline_receipt`: adds `diff_vs_baseline` with `new`, `open` and `resolved` finding IDs.
- `timestamp_utc`: pins the receipt timestamp for reproducible runs.

## Run it as an Actor

```json
{
  "tool": "audit_package",
  "arguments": {
    "ecosystem": "npm",
    "name": "zod",
    "version": "3.24.1",
    "deny_licenses": ["AGPL-3.0"]
  }
}
```

A manifest audit looks like this:

```json
{
  "tool": "audit_manifest_sbom",
  "arguments": {
    "manifest_type": "requirements.txt",
    "manifest_content": "requests==2.31.0\nflask==3.0.0\n",
    "fail_on_severity": "medium"
  }
}
```

Start it from the Apify Console, or call it through the Apify API and get the receipt back in the response:

```bash
curl -X POST "https://api.apify.com/v2/acts/m1vj~pkgguard-mcp/run-sync-get-dataset-items" \
  -H "Authorization: Bearer <YOUR_APIFY_TOKEN>" \
  -H "Content-Type: application/json" \
  -d @input.json
```

Each run writes one receipt to the default dataset.

## Connect over MCP (Standby)

In Apify Standby mode the Actor is a Streamable HTTP MCP server (protocol `2025-03-26`):

```
https://m1vj--pkgguard-mcp.apify.actor/mcp
```

```json
{
  "mcpServers": {
    "pkgguard": {
      "url": "https://m1vj--pkgguard-mcp.apify.actor/mcp",
      "headers": { "Authorization": "Bearer <YOUR_APIFY_TOKEN>" }
    }
  }
}
```

Standby also exposes:

- `POST /v1/{tool}` with the tool arguments as the JSON body
- `GET /openapi.json` (OpenAPI 3.0.2)
- `GET /.well-known/mcp.json` for discovery
- `GET /health`

`initialize`, `ping` and `tools/list` are free.

## Receipt

The `audit_package` input above returns a receipt shaped like this (`data` trimmed):

```json
{
  "schema_version": "pkgguard_receipt_v1",
  "tool": "audit_package",
  "timestamp_utc": "2026-12-17T00:00:00.000Z",
  "target_hash": "<64-hex sha256>",
  "status": "pass",
  "summary": "Audit passed for npm:zod@3.24.1: 0 OSV advisory(ies), license MIT, 0 warning(s).",
  "data": {
    "ecosystem": "npm",
    "name": "zod",
    "requested_version": "3.24.1",
    "resolved_version": "3.24.1",
    "deprecated": false,
    "yanked": false,
    "vulnerabilities": [],
    "typosquatting": { "suspicious": false, "closest_matches": [] }
  },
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

The full `data` object also carries `latest_stable_version`, `published_at`, `version_age_days`, `is_outdated`, `license`, `vulnerability_counts` and `scorecard`.

- `status` is `pass`, `fail` or `partial`.
- Each finding has `id`, `severity` (`error`, `warning`, `info`), `locator`, `message` and `remediation`.
- `receipt_sha256` is the SHA-256 of the receipt serialized as key-sorted JSON without that field. It proves the receipt was not edited after the fact. It is not a signature.

## Pricing

Pay-per-event. You pay once per completed receipt. There is no start fee.

| Tool | Event | Price (USD) |
|---|---|---:|
| `audit_package` | `package-audit` | $0.005 |
| `audit_manifest_sbom` | `sbom-audit` | $0.015 |
| `check_osv_vulnerabilities` | `osv-batch-check` | $0.005 |
| `compare_package_health` | `package-compare` | $0.010 |

A 100-dependency manifest audit is one `sbom-audit` event, not 100.

## Errors and billing

Invalid inputs and runtime failures are never charged. The event is charged only after a receipt is produced.

- Invalid input (unknown fields, malformed package names, more than 100 manifest or batch entries, fewer than 2 or more than 5 comparison candidates) returns `400` before any upstream call.
- Upstream outages, timeouts, oversized or malformed upstream responses, and exhausted retries on `429` or `503` return `502` or `504`.
- A package or version that does not exist is a result. You get a normal receipt with a `PACKAGE_NOT_FOUND` or `VERSION_NOT_FOUND` finding, which is useful for catching hallucinated package names, and it is charged.
- If Apify cannot confirm the charge, for instance because your spending limit is reached, the receipt is withheld and the call returns an error.

## Safety and privacy

- PkgGuard never fetches a URL you supply. It only talks to the five hosts listed above, over HTTPS, and re-checks every redirect against that list.
- It reads registry metadata only. Package archives are never downloaded or executed, and install scripts are never run.
- Upstream responses are capped at 4 MiB. Each request identifies itself with a descriptive User-Agent and backs off on rate limits.
- Only package names and versions are sent upstream. The rest of your manifest stays inside the Actor.

## FAQ

**Does it scan the package source code?**
No. It audits metadata, advisories and names. Archive contents and install scripts are listed under `not_tested`.

**How does typosquatting detection work?**
The package name is compared by edit distance and similarity against a bundled list of the 200 most popular packages in the same ecosystem. Close matches are reported with the distance and the reason.

**Which manifest formats are supported?**
`package.json`, `requirements.txt` and `Cargo.toml`. Lockfiles are not parsed.

**How do I see only new problems in CI?**
Save the previous receipt and pass it as `baseline_receipt`. `diff_vs_baseline.new` lists findings that were not there before.
