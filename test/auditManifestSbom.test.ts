import { describe, expect, test } from "bun:test";
import {
  InvalidInputError,
  auditManifestSbom,
  runTool,
  verifyReceiptHash,
} from "../packages/core/src/index.ts";
import { createMockUpstreamFetch } from "./fixtures/mockUpstream.ts";

describe("Tool 2: audit_manifest_sbom", () => {
  test("audits package.json via a SINGLE batched OSV call, enforces deny_licenses, and computes diff_vs_baseline", async () => {
    const { fetchImpl, stats } = createMockUpstreamFetch({ minimalOsvBatchStubs: true });

    const vulnerableManifest = JSON.stringify({
      name: "demo-app",
      dependencies: {
        lodash: "4.17.11",
        "agpl-lib": "2.0.0",
        zod: "3.24.1",
      },
      devDependencies: {
        "local-pkg": "workspace:*",
      },
    });

    const failReceipt = await auditManifestSbom(
      {
        manifest_type: "package.json",
        manifest_content: vulnerableManifest,
        deny_licenses: ["GPL-3.0", "AGPL-3.0"],
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );

    expect(stats.osvBatchCalls).toBe(1);
    expect(stats.osvSingleCalls).toBe(0);
    expect(stats.osvVulnHydrationCalls).toBe(2); // hydrated GHSA-jf85 + GHSA-p6mc once each
    expect(failReceipt.status).toBe("fail");
    expect(failReceipt.data.total_dependencies).toBe(4);
    expect(failReceipt.data.audited_dependencies).toBe(3); // workspace:* skipped
    expect(failReceipt.data.vulnerability_counts.critical).toBe(1);
    expect(failReceipt.data.vulnerability_counts.high).toBe(1);
    expect(failReceipt.data.license_summary.denied).toBe(1);
    expect(failReceipt.findings.some((f) => f.id === "LICENSE_DENIED:npm:agpl-lib")).toBe(true);
    expect(failReceipt.not_tested.some((n) => n.item.includes("local-pkg"))).toBe(true);
    expect(await verifyReceiptHash(failReceipt)).toBe(true);

    // Remediated manifest with exact pins + baseline_receipt -> pass + resolved diff
    const patchedManifest = JSON.stringify({
      name: "demo-app",
      dependencies: {
        lodash: "4.17.21",
        zod: "3.24.1",
      },
    });

    const passReceipt = await auditManifestSbom(
      {
        manifest_type: "package.json",
        manifest_content: patchedManifest,
        deny_licenses: ["GPL-3.0", "AGPL-3.0"],
        baseline_receipt: failReceipt,
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );

    expect(passReceipt.status).toBe("pass");
    expect(passReceipt.diff_vs_baseline?.new).toEqual([]);
    expect(passReceipt.diff_vs_baseline?.open).toEqual([]);
    expect(passReceipt.diff_vs_baseline?.resolved).toEqual([
      "LICENSE_DENIED:npm:agpl-lib",
      "VULN:GHSA-jf85-cpcp-j695:npm:lodash",
      "VULN:GHSA-p6mc-m468-83gw:npm:lodash",
    ]);
    expect(await verifyReceiptHash(passReceipt)).toBe(true);
  });

  test("parses requirements.txt and Cargo.toml accurately including comments, extras, inline tables, and sub-tables", async () => {
    const { fetchImpl } = createMockUpstreamFetch();

    const reqTxt = `
# Core HTTP dependencies
-r base.txt
requests[security]==2.28.0 ; python_version >= "3.9"
httpx>=0.28.1
unpinned-lib
`;
    const pyReceipt = await auditManifestSbom(
      {
        manifest_type: "requirements.txt",
        manifest_content: reqTxt,
        fail_on_severity: "medium",
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );
    expect(pyReceipt.status).toBe("fail");
    expect(pyReceipt.data.ecosystem).toBe("pypi");
    expect(pyReceipt.data.total_dependencies).toBe(3);
    expect(pyReceipt.data.audited_dependencies).toBe(1); // only requests==2.28.0 is exact-pinned; httpx>=0.28.1 & unpinned-lib are unpinned
    expect(pyReceipt.data.unpinned_dependencies).toBe(2);
    expect(pyReceipt.data.vulnerability_counts.medium).toBe(1);
    expect(pyReceipt.not_tested.some((n) => n.reason.includes("-r base.txt"))).toBe(true);
    expect(pyReceipt.not_tested.some((n) => n.item.includes("httpx"))).toBe(true);
    expect(await verifyReceiptHash(pyReceipt)).toBe(true);

    const cargoToml = `
[package]
name = "demo"
version = "0.1.0"

[dependencies]
serde = { version = "=1.0.215", features = ["derive"] }
local_helper = { path = "../local_helper" }

[dependencies.legacy-crate]
version = "=0.2.0"
`;
    const cargoReceipt = await auditManifestSbom(
      {
        manifest_type: "Cargo.toml",
        manifest_content: cargoToml,
        deny_licenses: ["GPL-3.0"],
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );
    expect(cargoReceipt.status).toBe("fail");
    expect(cargoReceipt.data.ecosystem).toBe("cargo");
    expect(cargoReceipt.data.vulnerability_counts.critical).toBe(1);
    expect(cargoReceipt.data.license_summary.denied).toBe(1);
    expect(cargoReceipt.findings.some((f) => f.id === "LICENSE_DENIED:cargo:legacy-crate")).toBe(true);
    expect(cargoReceipt.findings.some((f) => f.id === "VULN:RUSTSEC-2023-0001:cargo:legacy-crate")).toBe(true);
    expect(await verifyReceiptHash(cargoReceipt)).toBe(true);
  });

  test("marks unpinned version ranges across npm, PyPI, and Cargo as unpinned -> status 'partial' (never false 'pass') and skips OSV", async () => {
    // npm caret & tilde ranges
    const npmMock = createMockUpstreamFetch();
    const npmRangeReceipt = await auditManifestSbom(
      {
        manifest_type: "package.json",
        manifest_content: JSON.stringify({
          dependencies: {
            zod: "^3.24.1",
            lodash: "~4.17.21",
          },
        }),
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl: npmMock.fetchImpl },
    );
    expect(npmMock.stats.osvBatchCalls).toBe(0);
    expect(npmRangeReceipt.status).toBe("partial");
    expect(npmRangeReceipt.data.audited_dependencies).toBe(0);
    expect(npmRangeReceipt.data.unpinned_dependencies).toBe(2);
    expect(npmRangeReceipt.data.dependencies.every((d) => d.pin_status === "unpinned" && d.resolved_version === null)).toBe(true);
    expect(npmRangeReceipt.not_tested.some((n) => n.item.includes("zod"))).toBe(true);
    expect(npmRangeReceipt.not_tested.some((n) => n.item.includes("lodash"))).toBe(true);
    expect(await verifyReceiptHash(npmRangeReceipt)).toBe(true);

    // PyPI wildcard ==2.32.* and >= range
    const pyMock = createMockUpstreamFetch();
    const pyRangeReceipt = await auditManifestSbom(
      {
        manifest_type: "requirements.txt",
        manifest_content: "requests==2.32.*\nhttpx>=0.28.1\n",
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl: pyMock.fetchImpl },
    );
    expect(pyMock.stats.osvBatchCalls).toBe(0);
    expect(pyRangeReceipt.status).toBe("partial");
    expect(pyRangeReceipt.data.unpinned_dependencies).toBe(2);

    // Cargo bare "1.0" and "1.0.215" (caret ranges in Cargo) vs exact "=1.0.215"
    const cargoMock = createMockUpstreamFetch();
    const cargoRangeReceipt = await auditManifestSbom(
      {
        manifest_type: "Cargo.toml",
        manifest_content: `[dependencies]\nserde = "1.0"\n`,
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl: cargoMock.fetchImpl },
    );
    expect(cargoMock.stats.osvBatchCalls).toBe(0);
    expect(cargoRangeReceipt.status).toBe("partial");
    expect(cargoRangeReceipt.data.unpinned_dependencies).toBe(1);
    expect(cargoRangeReceipt.data.dependencies[0]?.pin_status).toBe("unpinned");
  });

  test("parses Cargo [target.'...'.dependencies] and [target.'...'.dev-dependencies] sections and sub-tables", async () => {
    const { fetchImpl } = createMockUpstreamFetch();
    const cargoToml = `
[package]
name = "cross-platform"
version = "0.1.0"

[target.'cfg(unix)'.dependencies]
serde = "=1.0.215"

[target.'cfg(windows)'.dev-dependencies]
legacy-crate = { version = "=0.2.0" }
`;

    // With include_dev_dependencies: true -> both serde and legacy-crate parsed (legacy-crate triggers critical CVE)
    const withDev = await auditManifestSbom(
      {
        manifest_type: "Cargo.toml",
        manifest_content: cargoToml,
        include_dev_dependencies: true,
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );
    expect(withDev.status).toBe("fail");
    expect(withDev.data.total_dependencies).toBe(2);
    expect(withDev.data.audited_dependencies).toBe(2);
    expect(withDev.data.dependencies.map((d) => d.name).sort()).toEqual(["legacy-crate", "serde"]);
    expect(withDev.findings.some((f) => f.id === "VULN:RUSTSEC-2023-0001:cargo:legacy-crate")).toBe(true);

    // With include_dev_dependencies: false -> target dev-dependencies excluded, only serde audited -> clean pass!
    const withoutDev = await auditManifestSbom(
      {
        manifest_type: "Cargo.toml",
        manifest_content: cargoToml,
        include_dev_dependencies: false,
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );
    expect(withoutDev.status).toBe("pass");
    expect(withoutDev.data.total_dependencies).toBe(1);
    expect(withoutDev.data.dependencies[0]?.name).toBe("serde");
    expect(withoutDev.data.dependencies[0]?.pin_status).toBe("pinned");
  });

  test("redacts credential-bearing URLs, pip index URLs, and git+ URLs from receipts and skipped lines", async () => {
    const { fetchImpl } = createMockUpstreamFetch();

    const pyReceipt = await auditManifestSbom(
      {
        manifest_type: "requirements.txt",
        manifest_content: [
          "--index-url https://deploy:supersecret123@pypi.internal.example/simple",
          "--extra-index-url=https://ghp_mySecretToken999@extra.internal.example/simple",
          "git+https://alice:topsecret@github.com/acme/private-lib.git@main",
          "private-pkg @ https://bob:hunter2@artifacts.internal.example/pkg.whl?token=tok_abc",
          "requests==2.32.3",
        ].join("\n"),
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );
    const pyJson = JSON.stringify(pyReceipt);
    expect(pyJson).not.toContain("supersecret123");
    expect(pyJson).not.toContain("ghp_mySecretToken999");
    expect(pyJson).not.toContain("topsecret");
    expect(pyJson).not.toContain("hunter2");
    expect(pyJson).not.toContain("tok_abc");
    expect(pyJson).not.toContain("pypi.internal.example");
    expect(pyJson).toContain("[REDACTED");

    const npmReceipt = await auditManifestSbom(
      {
        manifest_type: "package.json",
        manifest_content: JSON.stringify({
          dependencies: {
            "private-git": "git+https://ci:npmSecretPass@github.com/acme/repo.git#v1",
            "private-tar": "https://user:tarSecret@registry.internal.example/pkg.tgz?token=xyz999",
            zod: "3.24.1",
          },
        }),
        timestamp_utc: "2026-12-08T00:00:00.000Z",
      },
      { fetchImpl },
    );
    const npmJson = JSON.stringify(npmReceipt);
    expect(npmJson).not.toContain("npmSecretPass");
    expect(npmJson).not.toContain("tarSecret");
    expect(npmJson).not.toContain("xyz999");
    expect(npmJson).toContain("[REDACTED");
  });

  test("rejects manifests with > 100 dependencies with InvalidInputError (400) before any upstream call", async () => {
    const { fetchImpl, stats } = createMockUpstreamFetch();
    const deps: Record<string, string> = {};
    for (let i = 0; i < 101; i++) {
      deps[`pkg-${i}`] = "1.0.0";
    }
    await expect(
      runTool(
        "audit_manifest_sbom",
        {
          manifest_type: "package.json",
          manifest_content: JSON.stringify({ dependencies: deps }),
        },
        { fetchImpl },
      ),
    ).rejects.toThrow(InvalidInputError);
    expect(stats.calls.length).toBe(0);
  });
});
