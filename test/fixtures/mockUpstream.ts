import {
  PKGGUARD_USER_AGENT,
  type FetchLike,
} from "../../packages/core/src/index.ts";

export interface MockUpstreamStats {
  calls: Array<{ method: string; url: string; userAgent: string | null; accept: string | null }>;
  osvBatchCalls: number;
  osvSingleCalls: number;
  osvVulnHydrationCalls: number;
}

export interface MockUpstreamOptions {
  failUrlPattern?: RegExp;
  failStatus?: number;
  throwNetworkErrorFor?: RegExp;
  minimalOsvBatchStubs?: boolean;
}

export function createMockUpstreamFetch(options: MockUpstreamOptions = {}): {
  fetchImpl: FetchLike;
  stats: MockUpstreamStats;
} {
  const stats: MockUpstreamStats = {
    calls: [],
    osvBatchCalls: 0,
    osvSingleCalls: 0,
    osvVulnHydrationCalls: 0,
  };

  const fullVulns: Record<string, Record<string, unknown>> = {
    "GHSA-jf85-cpcp-j695": {
      id: "GHSA-jf85-cpcp-j695",
      aliases: ["CVE-2019-10744"],
      summary: "Prototype Pollution in lodash",
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
      database_specific: { severity: "CRITICAL" },
      affected: [
        {
          package: { ecosystem: "npm", name: "lodash" },
          ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.12" }] }],
        },
      ],
      references: [{ type: "ADVISORY", url: "https://github.com/advisories/GHSA-jf85-cpcp-j695" }],
    },
    "GHSA-p6mc-m468-83gw": {
      id: "GHSA-p6mc-m468-83gw",
      aliases: ["CVE-2020-8203"],
      summary: "Prototype Pollution in lodash zipObjectDeep",
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H" }],
      database_specific: { severity: "HIGH" },
      affected: [
        {
          package: { ecosystem: "npm", name: "lodash" },
          ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.19" }] }],
        },
      ],
    },
    "GHSA-j8r2-6x86-q33q": {
      id: "GHSA-j8r2-6x86-q33q",
      aliases: ["CVE-2023-32681"],
      summary: "Unintended leak of Proxy-Authorization header in requests",
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N" }],
      database_specific: { severity: "MODERATE" },
      affected: [
        {
          package: { ecosystem: "PyPI", name: "requests" },
          ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "2.3.0" }, { fixed: "2.31.0" }] }],
        },
      ],
    },
    "RUSTSEC-2023-0001": {
      id: "RUSTSEC-2023-0001",
      aliases: ["CVE-2023-22895"],
      summary: "Buffer overflow in legacy crate",
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
      affected: [
        {
          package: { ecosystem: "crates.io", name: "legacy-crate" },
          ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "0.2.5" }] }],
        },
      ],
    },
  };

  function resolveVulnsForQuery(ecosystem: string, name: string, version?: string): Record<string, unknown>[] {
    const eco = ecosystem.toLowerCase();
    const pkg = name.toLowerCase();
    if (eco === "npm" && pkg === "lodash" && version === "4.17.11") {
      return [fullVulns["GHSA-jf85-cpcp-j695"]!, fullVulns["GHSA-p6mc-m468-83gw"]!];
    }
    if (eco === "pypi" && pkg === "requests" && version === "2.28.0") {
      return [fullVulns["GHSA-j8r2-6x86-q33q"]!];
    }
    if (eco === "crates.io" && pkg === "legacy-crate" && version === "0.2.0") {
      return [fullVulns["RUSTSEC-2023-0001"]!];
    }
    return [];
  }

  const npmFixtures: Record<string, Record<string, unknown>> = {
    zod: {
      name: "zod",
      "dist-tags": { latest: "3.24.1" },
      license: "MIT",
      versions: {
        "3.24.1": { version: "3.24.1", license: "MIT" },
      },
      time: {
        "3.24.1": "2026-10-01T00:00:00.000Z",
      },
    },
    lodash: {
      name: "lodash",
      "dist-tags": { latest: "4.17.21" },
      license: "MIT",
      versions: {
        "4.17.11": { version: "4.17.11", license: "MIT" },
        "4.17.21": { version: "4.17.21", license: "MIT" },
      },
      time: {
        "4.17.11": "2018-09-12T00:00:00.000Z",
        "4.17.21": "2021-02-20T00:00:00.000Z",
      },
    },
    "agpl-lib": {
      name: "agpl-lib",
      "dist-tags": { latest: "2.0.0" },
      license: "AGPL-3.0-only",
      versions: {
        "2.0.0": { version: "2.0.0", license: "AGPL-3.0-only" },
      },
      time: {
        "2.0.0": "2026-09-15T00:00:00.000Z",
      },
    },
    "old-deprecated-pkg": {
      name: "old-deprecated-pkg",
      "dist-tags": { latest: "1.0.0" },
      license: "ISC",
      versions: {
        "1.0.0": {
          version: "1.0.0",
          license: "ISC",
          deprecated: "No longer maintained; use zod instead.",
        },
      },
      time: {
        "1.0.0": "2022-01-01T00:00:00.000Z",
      },
    },
    "dual-licensed": {
      name: "dual-licensed",
      "dist-tags": { latest: "1.2.0" },
      license: "MIT OR GPL-3.0-only",
      versions: {
        "1.2.0": { version: "1.2.0", license: "MIT OR GPL-3.0-only" },
      },
      time: {
        "1.2.0": "2026-11-01T00:00:00.000Z",
      },
    },
  };

  const pypiFixtures: Record<string, Record<string, unknown>> = {
    "requests/2.28.0": {
      info: {
        name: "requests",
        version: "2.28.0",
        license: "Apache 2.0",
        classifiers: ["License :: OSI Approved :: Apache Software License"],
        yanked: false,
      },
      urls: [{ upload_time_iso_8601: "2022-06-09T00:00:00.000Z", yanked: false }],
    },
    "requests/2.32.3": {
      info: {
        name: "requests",
        version: "2.32.3",
        license_expression: "Apache-2.0",
        classifiers: ["License :: OSI Approved :: Apache Software License"],
        yanked: false,
      },
      urls: [{ upload_time_iso_8601: "2026-08-01T00:00:00.000Z", yanked: false }],
    },
    requests: {
      info: {
        name: "requests",
        version: "2.32.3",
        license_expression: "Apache-2.0",
        classifiers: ["License :: OSI Approved :: Apache Software License"],
        yanked: false,
      },
      urls: [{ upload_time_iso_8601: "2026-08-01T00:00:00.000Z", yanked: false }],
    },
    "yanked-py/0.9.0": {
      info: {
        name: "yanked-py",
        version: "0.9.0",
        license: "MIT",
        yanked: true,
        yanked_reason: "Broken wheel packaging",
      },
      urls: [{ upload_time_iso_8601: "2025-05-01T00:00:00.000Z", yanked: true, yanked_reason: "Broken wheel packaging" }],
    },
    httpx: {
      info: {
        name: "httpx",
        version: "0.28.1",
        license_expression: "BSD-3-Clause",
        yanked: false,
      },
      urls: [{ upload_time_iso_8601: "2026-11-15T00:00:00.000Z", yanked: false }],
    },
  };

  const cargoFixtures: Record<string, Record<string, unknown>> = {
    serde: {
      crate: {
        id: "serde",
        name: "serde",
        max_stable_version: "1.0.215",
        updated_at: "2026-11-10T00:00:00.000Z",
      },
      versions: [
        { num: "1.0.215", yanked: false, license: "MIT OR Apache-2.0", created_at: "2026-11-10T00:00:00.000Z" },
        { num: "1.0.190", yanked: true, license: "MIT OR Apache-2.0", created_at: "2023-10-01T00:00:00.000Z" },
      ],
    },
    "legacy-crate": {
      crate: {
        id: "legacy-crate",
        name: "legacy-crate",
        max_stable_version: "0.2.5",
        updated_at: "2024-02-01T00:00:00.000Z",
      },
      versions: [
        { num: "0.2.5", yanked: false, license: "GPL-3.0-only", created_at: "2024-02-01T00:00:00.000Z" },
        { num: "0.2.0", yanked: false, license: "GPL-3.0-only", created_at: "2023-01-01T00:00:00.000Z" },
      ],
    },
  };

  const depsDevVersions: Record<string, Record<string, unknown>> = {
    "npm/zod/3.24.1": {
      licenses: ["MIT"],
      publishedAt: "2026-10-01T00:00:00.000Z",
      relatedProjects: [{ projectKey: { id: "github.com/colinhacks/zod" }, relationType: "SOURCE_REPO" }],
    },
    "npm/lodash/4.17.21": {
      licenses: ["MIT"],
      publishedAt: "2021-02-20T00:00:00.000Z",
      relatedProjects: [{ projectKey: { id: "github.com/lodash/lodash" }, relationType: "SOURCE_REPO" }],
    },
    "npm/agpl-lib/2.0.0": {
      licenses: ["AGPL-3.0-only"],
      publishedAt: "2026-09-15T00:00:00.000Z",
    },
    "pypi/requests/2.32.3": {
      licenses: ["Apache-2.0"],
      publishedAt: "2026-08-01T00:00:00.000Z",
      relatedProjects: [{ projectKey: { id: "github.com/psf/requests" }, relationType: "SOURCE_REPO" }],
    },
    "pypi/httpx/0.28.1": {
      licenses: ["BSD-3-Clause"],
      publishedAt: "2026-11-15T00:00:00.000Z",
      relatedProjects: [{ projectKey: { id: "github.com/encode/httpx" }, relationType: "SOURCE_REPO" }],
    },
    "cargo/serde/1.0.215": {
      licenses: ["MIT", "Apache-2.0"],
      publishedAt: "2026-11-10T00:00:00.000Z",
      relatedProjects: [{ projectKey: { id: "github.com/serde-rs/serde" }, relationType: "SOURCE_REPO" }],
    },
  };

  const depsDevProjects: Record<string, Record<string, unknown>> = {
    "github.com/colinhacks/zod": {
      projectKey: { id: "github.com/colinhacks/zod" },
      scorecard: { date: "2026-11-20", overallScore: 8.2 },
    },
    "github.com/lodash/lodash": {
      projectKey: { id: "github.com/lodash/lodash" },
      scorecard: { date: "2026-11-20", overallScore: 5.5 },
    },
    "github.com/psf/requests": {
      projectKey: { id: "github.com/psf/requests" },
      scorecard: { date: "2026-11-20", overallScore: 7.4 },
    },
    "github.com/encode/httpx": {
      projectKey: { id: "github.com/encode/httpx" },
      scorecard: { date: "2026-11-20", overallScore: 8.6 },
    },
    "github.com/serde-rs/serde": {
      projectKey: { id: "github.com/serde-rs/serde" },
      scorecard: { date: "2026-11-20", overallScore: 7.8 },
    },
  };

  const fetchImpl: FetchLike = async (input, init) => {
    const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    const ua = headers.get("user-agent");
    const accept = headers.get("accept");
    stats.calls.push({ method, url: urlStr, userAgent: ua, accept });

    if (ua !== PKGGUARD_USER_AGENT) {
      return new Response(JSON.stringify({ error: "Missing required PkgGuard User-Agent" }), { status: 403 });
    }

    if (options.throwNetworkErrorFor?.test(urlStr)) {
      throw new Error("ECONNREFUSED mock upstream failure");
    }
    if (options.failUrlPattern?.test(urlStr)) {
      return new Response("upstream error", { status: options.failStatus ?? 503 });
    }

    const parsed = new URL(urlStr);

    // 1. api.osv.dev
    if (parsed.hostname === "api.osv.dev") {
      if (parsed.pathname === "/v1/query" && method === "POST") {
        stats.osvSingleCalls++;
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          package?: { ecosystem?: string; name?: string };
          version?: string;
        };
        const vulns = resolveVulnsForQuery(
          body.package?.ecosystem ?? "",
          body.package?.name ?? "",
          body.version,
        );
        return new Response(JSON.stringify(vulns.length > 0 ? { vulns } : {}), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (parsed.pathname === "/v1/querybatch" && method === "POST") {
        stats.osvBatchCalls++;
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          queries?: Array<{ package?: { ecosystem?: string; name?: string }; version?: string }>;
        };
        const results = (body.queries ?? []).map((q) => {
          const vulns = resolveVulnsForQuery(
            q.package?.ecosystem ?? "",
            q.package?.name ?? "",
            q.version,
          );
          if (vulns.length === 0) return {};
          if (options.minimalOsvBatchStubs) {
            return {
              vulns: vulns.map((v) => ({ id: v["id"], modified: "2026-01-01T00:00:00Z" })),
            };
          }
          return { vulns };
        });
        return new Response(JSON.stringify({ results }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      if (parsed.pathname.startsWith("/v1/vulns/") && method === "GET") {
        stats.osvVulnHydrationCalls++;
        const vulnId = decodeURIComponent(parsed.pathname.slice("/v1/vulns/".length));
        const found = fullVulns[vulnId];
        if (!found) return new Response("not found", { status: 404 });
        return new Response(JSON.stringify(found), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
    }

    // 2. registry.npmjs.org (supports /{pkg}, /{pkg}/{version}, and /{pkg}/latest)
    if (parsed.hostname === "registry.npmjs.org") {
      const segments = parsed.pathname.split("/").filter(Boolean);
      if (segments.length === 1) {
        const pkgName = decodeURIComponent(segments[0]!);
        const found = npmFixtures[pkgName];
        if (!found) return new Response("Not Found", { status: 404 });
        return new Response(JSON.stringify(found), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (segments.length === 2) {
        const pkgName = decodeURIComponent(segments[0]!);
        const verOrTag = decodeURIComponent(segments[1]!);
        const found = npmFixtures[pkgName] as
          | {
              "dist-tags"?: Record<string, string>;
              versions?: Record<string, Record<string, unknown>>;
            }
          | undefined;
        if (!found) return new Response("Not Found", { status: 404 });
        const resolvedVer =
          verOrTag === "latest" ? found["dist-tags"]?.["latest"] : verOrTag;
        const verObj = resolvedVer ? found.versions?.[resolvedVer] : undefined;
        if (!verObj) return new Response("Not Found", { status: 404 });
        return new Response(JSON.stringify(verObj), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("Not Found", { status: 404 });
    }

    // 3. pypi.org
    if (parsed.hostname === "pypi.org") {
      const parts = parsed.pathname.split("/").filter(Boolean); // ["pypi", name, "json"] or ["pypi", name, ver, "json"]
      if (parts[0] === "pypi" && parts[parts.length - 1] === "json") {
        const key =
          parts.length === 4
            ? `${decodeURIComponent(parts[1]!)}/${decodeURIComponent(parts[2]!)}`
            : decodeURIComponent(parts[1]!);
        const found = pypiFixtures[key];
        if (!found) return new Response("Not Found", { status: 404 });
        return new Response(JSON.stringify(found), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
    }

    // 4. crates.io
    if (parsed.hostname === "crates.io") {
      const prefix = "/api/v1/crates/";
      if (parsed.pathname.startsWith(prefix)) {
        const crateName = decodeURIComponent(parsed.pathname.slice(prefix.length));
        const found = cargoFixtures[crateName];
        if (!found) return new Response("Not Found", { status: 404 });
        return new Response(JSON.stringify(found), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
    }

    // 5. api.deps.dev
    if (parsed.hostname === "api.deps.dev") {
      const verMatch = /^\/v3\/systems\/([^/]+)\/packages\/([^/]+)\/versions\/([^/]+)$/.exec(
        parsed.pathname,
      );
      if (verMatch) {
        const key = `${verMatch[1]}/${decodeURIComponent(verMatch[2]!)}/${decodeURIComponent(verMatch[3]!)}`;
        const found = depsDevVersions[key];
        if (!found) return new Response("Not Found", { status: 404 });
        return new Response(JSON.stringify(found), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }

      const pkgMatch = /^\/v3\/systems\/([^/]+)\/packages\/([^/]+)$/.exec(parsed.pathname);
      if (pkgMatch) {
        const sys = pkgMatch[1]!;
        const pkg = decodeURIComponent(pkgMatch[2]!);
        if (sys === "pypi" && pkg === "requests") {
          return new Response(
            JSON.stringify({
              versions: [
                { versionKey: { version: "2.32.3" }, isDefault: true, publishedAt: "2026-08-01T00:00:00.000Z" },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response("Not Found", { status: 404 });
      }

      const projMatch = /^\/v3\/projects\/([^/]+)$/.exec(parsed.pathname);
      if (projMatch) {
        const projectId = decodeURIComponent(projMatch[1]!);
        const found = depsDevProjects[projectId];
        if (!found) return new Response("Not Found", { status: 404 });
        return new Response(JSON.stringify(found), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
    }

    return new Response("Not Found", { status: 404 });
  };

  return { fetchImpl, stats };
}
