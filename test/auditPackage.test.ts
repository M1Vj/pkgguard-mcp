import { describe, expect, test } from "bun:test";
import {
  InvalidInputError,
  NPM_ABBREVIATED_ACCEPT,
  auditPackage,
  runTool,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";
import { createMockUpstreamFetch } from "./fixtures/mockUpstream.ts";

describe("Tool 1: audit_package", () => {
  test("passes cleanly for healthy npm package with OpenSSF Scorecard and verifiable SHA-256 receipt", async () => {
    const { fetchImpl } = createMockUpstreamFetch();
    const receipt = await auditPackage(
      {
        ecosystem: "npm",
        name: "zod",
        version: "3.24.1",
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );

    expect(receipt.schema_version).toBe("pkgguard_receipt_v1");
    expect(receipt.status).toBe("pass");
    expect(receipt.findings).toEqual([]);
    expect(receipt.diff_vs_baseline).toBeNull();
    expect(receipt.not_tested.length).toBeGreaterThan(0);
    expect(receipt.data.resolved_version).toBe("3.24.1");
    expect(receipt.data.latest_stable_version).toBe("3.24.1");
    expect(receipt.data.is_outdated).toBe(false);
    expect(receipt.data.version_age_days).toBe(68);
    expect(receipt.data.license.spdx).toBe("MIT");
    expect(receipt.data.license.copyleft_warning).toBe(false);
    expect(receipt.data.scorecard?.overall_score).toBe(8.2);
    expect(receipt.data.typosquatting.suspicious).toBe(false);
    expect(await verifyReceiptHash(receipt)).toBe(true);
  });

  test("flags OSV critical/high vulnerabilities, fixed versions, and computes baseline diff on upgrade", async () => {
    const { fetchImpl } = createMockUpstreamFetch();

    const vulnReceipt = await auditPackage(
      {
        ecosystem: "npm",
        name: "lodash",
        version: "4.17.11",
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );
    expect(vulnReceipt.status).toBe("fail");
    expect(vulnReceipt.data.vulnerability_counts.critical).toBe(1);
    expect(vulnReceipt.data.vulnerability_counts.high).toBe(1);
    expect(vulnReceipt.data.is_outdated).toBe(true);
    expect(vulnReceipt.data.vulnerabilities[0]?.aliases).toContain("CVE-2019-10744");
    expect(vulnReceipt.data.vulnerabilities[0]?.fixed_versions).toContain("4.17.12");
    expect(await verifyReceiptHash(vulnReceipt)).toBe(true);

    // Upgrade to 4.17.21 and diff against prior receipt
    const cleanReceipt = await auditPackage(
      {
        ecosystem: "npm",
        name: "lodash",
        version: "4.17.21",
        baseline_receipt: vulnReceipt,
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );
    expect(cleanReceipt.status).toBe("pass");
    expect(cleanReceipt.diff_vs_baseline?.resolved).toEqual([
      "VULN:GHSA-jf85-cpcp-j695:npm:lodash",
      "VULN:GHSA-p6mc-m468-83gw:npm:lodash",
    ]);
    expect(cleanReceipt.diff_vs_baseline?.new).toEqual([]);
    expect(await verifyReceiptHash(cleanReceipt)).toBe(true);
  });

  test("flags AGPL copyleft & deny_licenses, deprecated npm, yanked PyPI/Cargo, and typosquatted nonexistent packages", async () => {
    const { fetchImpl } = createMockUpstreamFetch();

    // AGPL denied by policy
    const agplReceipt = await auditPackage(
      {
        ecosystem: "npm",
        name: "agpl-lib",
        deny_licenses: ["AGPL-3.0"],
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );
    expect(agplReceipt.status).toBe("fail");
    expect(agplReceipt.data.license.copyleft_warning).toBe(true);
    expect(agplReceipt.data.license.denied_by_policy).toBe(true);
    expect(agplReceipt.findings.some((f) => f.id === "LICENSE_DENIED:npm:agpl-lib")).toBe(true);

    // Deprecated npm package
    const depReceipt = await auditPackage(
      { ecosystem: "npm", name: "old-deprecated-pkg", timestamp_utc: "2026-12-08T00:00:00.000Z" },
      { fetchImpl },
    );
    expect(depReceipt.data.deprecated).toBe(true);
    expect(depReceipt.findings.some((f) => f.id.startsWith("PACKAGE_DEPRECATED:"))).toBe(true);

    // Yanked PyPI release
    const yankedPypi = await auditPackage(
      { ecosystem: "pypi", name: "yanked-py", version: "0.9.0", timestamp_utc: "2026-12-08T00:00:00.000Z" },
      { fetchImpl },
    );
    expect(yankedPypi.status).toBe("fail");
    expect(yankedPypi.data.yanked).toBe(true);
    expect(yankedPypi.findings.some((f) => f.id === "VERSION_YANKED:pypi:yanked-py@0.9.0")).toBe(true);

    // Yanked Cargo crate release
    const yankedCargo = await auditPackage(
      { ecosystem: "cargo", name: "serde", version: "1.0.190", timestamp_utc: "2026-12-08T00:00:00.000Z" },
      { fetchImpl },
    );
    expect(yankedCargo.status).toBe("fail");
    expect(yankedCargo.data.yanked).toBe(true);
    expect(yankedCargo.data.license.spdx).toBe("MIT OR Apache-2.0");

    // Nonexistent typosquatted package -> PACKAGE_NOT_FOUND + TYPOSQUAT_SUSPECTED (both errors)
    const typoReceipt = await auditPackage(
      { ecosystem: "npm", name: "loadash", timestamp_utc: "2026-12-08T00:00:00.000Z" },
      { fetchImpl },
    );
    expect(typoReceipt.status).toBe("fail");
    expect(typoReceipt.data.registry_status).toBe("package_not_found");
    expect(typoReceipt.data.typosquatting.suspicious).toBe(true);
    expect(typoReceipt.findings.some((f) => f.id === "PACKAGE_NOT_FOUND:npm:loadash")).toBe(true);
    expect(typoReceipt.findings.some((f) => f.id === "TYPOSQUAT_SUSPECTED:npm:loadash")).toBe(true);
  });

  test("rejects invalid ecosystem, illegal package name, or unknown properties with InvalidInputError (400)", async () => {
    const { fetchImpl, stats } = createMockUpstreamFetch();
    await expect(
      runTool("audit_package", { ecosystem: "ruby", name: "rails" }, { fetchImpl }),
    ).rejects.toThrow(InvalidInputError);
    await expect(
      runTool("audit_package", { ecosystem: "npm", name: "../etc/passwd" }, { fetchImpl }),
    ).rejects.toThrow(InvalidInputError);
    await expect(
      runTool("audit_package", { ecosystem: "npm", name: "zod", extra_field: true }, { fetchImpl }),
    ).rejects.toThrow(InvalidInputError);
    expect(stats.calls.length).toBe(0);
  });

  test("uses single-version npm endpoint when version is specified, abbreviated Accept header for latest, and falls back to /latest + deps.dev on huge packuments", async () => {
    const { fetchImpl, stats } = createMockUpstreamFetch();

    // 1. Version specified -> hits /zod/3.24.1 directly (NOT full /zod packument)
    const verReceipt = await auditPackage(
      { ecosystem: "npm", name: "zod", version: "3.24.1", timestamp_utc: "2026-12-08T00:00:00.000Z" },
      { fetchImpl },
    );
    expect(verReceipt.status).toBe("pass");
    expect(stats.calls.some((c) => c.url === "https://registry.npmjs.org/zod/3.24.1")).toBe(true);
    expect(stats.calls.some((c) => c.url === "https://registry.npmjs.org/zod")).toBe(false);

    // 2. Version omitted -> sends Accept: application/vnd.npm.install-v1+json and enriches missing `time` from deps.dev
    const seenCalls: Array<{ url: string; accept: string | null }> = [];
    const abbreviatedFetch = async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const accept = new Headers(init?.headers).get("accept");
      seenCalls.push({ url, accept });
      if (url === "https://registry.npmjs.org/react") {
        // Real npm abbreviated metadata omits `time` and top-level `license`
        return new Response(
          JSON.stringify({
            name: "react",
            "dist-tags": { latest: "19.3.1" },
            versions: { "19.3.1": { name: "react", version: "19.3.1" } },
          }),
          { status: 200, headers: { "Content-Type": "application/vnd.npm.install-v1+json" } },
        );
      }
      if (url === "https://api.deps.dev/v3/systems/npm/packages/react/versions/19.3.1") {
        return new Response(
          JSON.stringify({
            licenses: ["MIT"],
            publishedAt: "2026-11-01T00:00:00.000Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url === "https://api.osv.dev/v1/query") {
        return new Response(JSON.stringify({}), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const reactReceipt = await auditPackage(
      { ecosystem: "npm", name: "react", include_scorecard: false, timestamp_utc: "2026-12-08T00:00:00.000Z" },
      { fetchImpl: abbreviatedFetch },
    );
    expect(reactReceipt.status).toBe("pass");
    expect(reactReceipt.data.resolved_version).toBe("19.3.1");
    expect(reactReceipt.data.published_at).toBe("2026-11-01T00:00:00.000Z");
    expect(reactReceipt.data.license.spdx).toBe("MIT");
    const npmCall = seenCalls.find((c) => c.url === "https://registry.npmjs.org/react");
    expect(npmCall?.accept).toBe(NPM_ABBREVIATED_ACCEPT);

    // 3. Oversize abbreviated packument (> 4 MiB, e.g. typescript) falls back cleanly to /typescript/latest + deps.dev
    const hugeFetch = async (input: string | URL | Request) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://registry.npmjs.org/typescript") {
        return new Response("{}", {
          status: 200,
          headers: { "Content-Length": String(9 * 1024 * 1024) },
        });
      }
      if (url === "https://registry.npmjs.org/typescript/latest") {
        return new Response(
          JSON.stringify({ name: "typescript", version: "7.0.2", license: "Apache-2.0" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url === "https://api.deps.dev/v3/systems/npm/packages/typescript/versions/7.0.2") {
        return new Response(
          JSON.stringify({ licenses: ["Apache-2.0"], publishedAt: "2026-07-08T15:55:18Z" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url === "https://api.osv.dev/v1/query") {
        return new Response(JSON.stringify({}), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const tsReceipt = await auditPackage(
      { ecosystem: "npm", name: "typescript", include_scorecard: false, timestamp_utc: "2026-12-08T00:00:00.000Z" },
      { fetchImpl: hugeFetch },
    );
    expect(tsReceipt.status).toBe("pass");
    expect(tsReceipt.data.resolved_version).toBe("7.0.2");
    expect(tsReceipt.data.license.spdx).toBe("Apache-2.0");
    expect(tsReceipt.data.published_at).toBe("2026-07-08T15:55:18Z");
  });

  test("downgrades audit_package to 'partial' when OSV returns unknown-severity advisory or next_page_token", async () => {
    const unknownOsvFetch = async (input: string | URL | Request) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === "https://registry.npmjs.org/zod/3.24.1" || url === "https://registry.npmjs.org/zod/latest") {
        return new Response(JSON.stringify({ name: "zod", version: "3.24.1", license: "MIT" }), { status: 200 });
      }
      if (url === "https://api.osv.dev/v1/query") {
        return new Response(
          JSON.stringify({
            vulns: [{ id: "GHSA-unrated-0001", summary: "Unrated advisory without CVSS" }],
            next_page_token: "page-2-token",
          }),
          { status: 200 },
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const receipt = await auditPackage(
      { ecosystem: "npm", name: "zod", version: "3.24.1", include_scorecard: false, timestamp_utc: "2026-12-08T00:00:00.000Z" },
      { fetchImpl: unknownOsvFetch },
    );
    expect(receipt.status).toBe("partial");
    expect(receipt.data.vulnerability_counts.unknown).toBe(1);
    expect(receipt.findings.some((f) => f.id === "VULN:GHSA-unrated-0001:npm:zod" && f.severity === "warning")).toBe(true);
    expect(receipt.not_tested.some((n) => n.item.includes("next_page_token"))).toBe(true);
    expect(receipt.not_tested.some((n) => n.item.includes("unrated"))).toBe(true);
  });
});
