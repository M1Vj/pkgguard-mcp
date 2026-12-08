import { describe, expect, test } from "bun:test";
import {
  InvalidInputError,
  OperationalFetchError,
  checkOsvVulnerabilities,
  comparePackageHealth,
  runTool,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";
import { createMockUpstreamFetch } from "./fixtures/mockUpstream.ts";

describe("Tools 3 & 4: check_osv_vulnerabilities & compare_package_health", () => {
  test("check_osv_vulnerabilities performs single querybatch, hydrates stubs, groups severities, and returns upgrade recommendations", async () => {
    const { fetchImpl, stats } = createMockUpstreamFetch({ minimalOsvBatchStubs: true });

    const receipt = await checkOsvVulnerabilities(
      {
        packages: [
          { ecosystem: "npm", name: "lodash", version: "4.17.11" },
          { ecosystem: "pypi", name: "requests", version: "2.28.0" },
          { ecosystem: "cargo", name: "serde", version: "1.0.215" },
        ],
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );

    expect(stats.osvBatchCalls).toBe(1);
    expect(receipt.status).toBe("fail");
    expect(receipt.data.total_packages).toBe(3);
    expect(receipt.data.vulnerable_packages).toBe(2);
    expect(receipt.data.vulnerability_counts).toEqual({
      critical: 1,
      high: 1,
      medium: 1,
      low: 0,
      unknown: 0,
      total: 3,
    });
    expect(receipt.data.upgrade_recommendations.length).toBe(2);
    expect(receipt.data.upgrade_recommendations[0]).toEqual({
      ecosystem: "npm",
      name: "lodash",
      current_version: "4.17.11",
      recommended_version: "4.17.19",
      fixes_vuln_ids: ["GHSA-jf85-cpcp-j695", "GHSA-p6mc-m468-83gw"],
      highest_severity: "critical",
    });
    expect(receipt.data.upgrade_recommendations[1]?.recommended_version).toBe("2.31.0");
    expect(await verifyReceiptHash(receipt)).toBe(true);
  });

  test("check_osv_vulnerabilities rejects 0 or > 100 packages with InvalidInputError (400)", async () => {
    const { fetchImpl, stats } = createMockUpstreamFetch();
    await expect(
      runTool("check_osv_vulnerabilities", { packages: [] }, { fetchImpl }),
    ).rejects.toThrow(InvalidInputError);

    const tooMany = Array.from({ length: 101 }, (_, i) => ({
      ecosystem: "npm",
      name: `pkg-${i}`,
      version: "1.0.0",
    }));
    await expect(
      runTool("check_osv_vulnerabilities", { packages: tooMany }, { fetchImpl }),
    ).rejects.toThrow(InvalidInputError);
    expect(stats.calls.length).toBe(0);
  });

  test("compare_package_health ranks 2..5 candidates deterministically with OpenSSF Scorecard and comparison table", async () => {
    const { fetchImpl, stats } = createMockUpstreamFetch();

    const receipt = await comparePackageHealth(
      {
        packages: [
          { ecosystem: "npm", name: "old-deprecated-pkg" },
          { ecosystem: "npm", name: "agpl-lib" },
          { ecosystem: "npm", name: "zod" },
          { ecosystem: "pypi", name: "httpx" },
        ],
        deny_licenses: ["AGPL-3.0"],
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );

    expect(stats.osvBatchCalls).toBe(1);
    expect(receipt.status).toBe("pass");
    expect(receipt.data.total_compared).toBe(4);
    expect(receipt.data.comparison_table.length).toBe(4);
    // Both httpx (scorecard 8.6, 23 days old) and zod (scorecard 8.2, 68 days old) score 100; httpx wins tiebreaker on Scorecard 8.6 > 8.2
    expect(receipt.data.ranked_packages[0]?.name).toBe("httpx");
    expect(receipt.data.ranked_packages[1]?.name).toBe("zod");
    expect(receipt.data.ranked_packages[0]?.rank).toBe(1);
    expect(receipt.data.ranked_packages[0]?.scorecard?.overall_score).toBe(8.6);
    expect(receipt.data.recommended?.name).toBe("httpx");
    // agpl-lib (denied -40 -> 60) and old-deprecated-pkg (deprecated -30, stale -20 -> 50) rank below
    expect(receipt.data.ranked_packages[2]?.name).toBe("agpl-lib");
    expect(receipt.data.ranked_packages[3]?.name).toBe("old-deprecated-pkg");
    expect(await verifyReceiptHash(receipt)).toBe(true);
  });

  test("compare_package_health rejects < 2, > 5, or duplicate candidates with InvalidInputError (400)", async () => {
    const { fetchImpl, stats } = createMockUpstreamFetch();
    await expect(
      runTool("compare_package_health", { packages: [{ ecosystem: "npm", name: "zod" }] }, { fetchImpl }),
    ).rejects.toThrow(InvalidInputError);
    await expect(
      runTool(
        "compare_package_health",
        {
          packages: [
            { ecosystem: "npm", name: "a1" },
            { ecosystem: "npm", name: "a2" },
            { ecosystem: "npm", name: "a3" },
            { ecosystem: "npm", name: "a4" },
            { ecosystem: "npm", name: "a5" },
            { ecosystem: "npm", name: "a6" },
          ],
        },
        { fetchImpl },
      ),
    ).rejects.toThrow(InvalidInputError);
    await expect(
      runTool(
        "compare_package_health",
        {
          packages: [
            { ecosystem: "npm", name: "zod" },
            { ecosystem: "npm", name: "zod" },
          ],
        },
        { fetchImpl },
      ),
    ).rejects.toThrow(InvalidInputError);
    expect(stats.calls.length).toBe(0);
  });

  test("OSV querybatch validates results.length === queries.length and downgrades to 'partial' on next_page_token, 404/failed stub hydration, or unknown severity", async () => {
    // 1. Truncated/malformed results length -> throws OperationalFetchError (502)
    await expect(
      checkOsvVulnerabilities(
        {
          packages: [
            { ecosystem: "npm", name: "zod", version: "3.24.1" },
            { ecosystem: "npm", name: "lodash", version: "4.17.21" },
          ],
        },
        {
          fetchImpl: async () =>
            new Response(JSON.stringify({ results: [{}] }), { status: 200 }),
        },
      ),
    ).rejects.toThrow(OperationalFetchError);

    // 2. next_page_token -> recorded in not_tested[] and status downgraded to 'partial' (never clean 'pass')
    const paginatedReceipt = await checkOsvVulnerabilities(
      {
        packages: [{ ecosystem: "npm", name: "zod", version: "3.24.1" }],
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      {
        fetchImpl: async () =>
          new Response(
            JSON.stringify({ results: [{ vulns: [], next_page_token: "tok-next-page" }] }),
            { status: 200 },
          ),
      },
    );
    expect(paginatedReceipt.status).toBe("partial");
    expect(paginatedReceipt.not_tested.some((n) => n.reason.includes("next_page_token"))).toBe(true);

    // 3. 404 stub hydration -> recorded in not_tested[] + unknown severity -> status 'partial' (never clean 'pass')
    const failedHydrationReceipt = await checkOsvVulnerabilities(
      {
        packages: [{ ecosystem: "npm", name: "zod", version: "3.24.1" }],
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      {
        fetchImpl: async (input) => {
          const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
          if (url.endsWith("/v1/querybatch")) {
            return new Response(
              JSON.stringify({ results: [{ vulns: [{ id: "GHSA-missing-404" }] }] }),
              { status: 200 },
            );
          }
          if (url.includes("/v1/vulns/GHSA-missing-404")) {
            return new Response("Not Found", { status: 404 });
          }
          return new Response("Not Found", { status: 404 });
        },
      },
    );
    expect(failedHydrationReceipt.status).toBe("partial");
    expect(failedHydrationReceipt.data.vulnerability_counts.unknown).toBe(1);
    expect(failedHydrationReceipt.findings.some((f) => f.id.includes("GHSA-missing-404") && f.severity === "warning")).toBe(true);
    expect(failedHydrationReceipt.not_tested.some((n) => n.reason.includes("GHSA-missing-404"))).toBe(true);
    expect(failedHydrationReceipt.not_tested.some((n) => n.item.includes("unrated"))).toBe(true);
  });
});
