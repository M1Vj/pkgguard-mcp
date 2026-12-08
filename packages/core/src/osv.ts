import { fetchAllowlistedJson, mapWithConcurrency } from "./upstream.ts";
import {
  OperationalFetchError,
  type Ecosystem,
  type FailOnSeverity,
  type ToolExecutionOptions,
  type VulnerabilityCounts,
  type VulnerabilityRecord,
  type VulnerabilitySeverity,
} from "./types.ts";

export const OSV_QUERY_URL = "https://api.osv.dev/v1/query";
export const OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch";
export const OSV_VULN_URL_PREFIX = "https://api.osv.dev/v1/vulns";

const MAX_ENRICHED_VULNS = 50;

export function toOsvEcosystem(ecosystem: Ecosystem): "npm" | "PyPI" | "crates.io" {
  switch (ecosystem) {
    case "npm":
      return "npm";
    case "pypi":
      return "PyPI";
    case "cargo":
      return "crates.io";
  }
}

export interface RawOsvVuln {
  id: string;
  modified?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: Array<{ type?: string; score?: string }>;
  affected?: Array<{
    package?: { ecosystem?: string; name?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string; last_affected?: string }>;
    }>;
    ecosystem_specific?: { severity?: string };
  }>;
  references?: Array<{ type?: string; url?: string }>;
  database_specific?: { severity?: string };
}

interface RawOsvQueryResponse {
  vulns?: RawOsvVuln[];
  next_page_token?: string;
}

interface RawOsvBatchResponse {
  results?: Array<{ vulns?: RawOsvVuln[]; next_page_token?: string }>;
}

const SEVERITY_WEIGHT: Record<VulnerabilitySeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  unknown: 0,
};

export function severityMeetsThreshold(
  severity: VulnerabilitySeverity,
  threshold: FailOnSeverity,
): boolean {
  return SEVERITY_WEIGHT[severity] >= SEVERITY_WEIGHT[threshold];
}

export function compareVulnerabilitySeverity(
  a: VulnerabilitySeverity,
  b: VulnerabilitySeverity,
): number {
  return SEVERITY_WEIGHT[b] - SEVERITY_WEIGHT[a];
}

function roundUp1Decimal(val: number): number {
  const intInput = Math.round(val * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

/**
 * Deterministic FIRST.org CVSS v3.0 / v3.1 base score calculation from vector string.
 */
export function calculateCvssV3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//i.test(vector)) return null;
  const metrics: Record<string, string> = {};
  for (const part of vector.split("/").slice(1)) {
    const [k, v] = part.split(":");
    if (k && v) metrics[k.toUpperCase()] = v.toUpperCase();
  }

  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaMap: Record<string, number> = { H: 0.56, L: 0.22, N: 0.0 };

  const scope = metrics["S"];
  const av = avMap[metrics["AV"] ?? ""];
  const ac = acMap[metrics["AC"] ?? ""];
  const ui = uiMap[metrics["UI"] ?? ""];
  const c = ciaMap[metrics["C"] ?? ""];
  const i = ciaMap[metrics["I"] ?? ""];
  const a = ciaMap[metrics["A"] ?? ""];
  const prKey = metrics["PR"] ?? "";

  if (
    (scope !== "U" && scope !== "C") ||
    av === undefined ||
    ac === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return null;
  }

  const prUnchanged: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
  const prChanged: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
  const pr = scope === "C" ? prChanged[prKey] : prUnchanged[prKey];
  if (pr === undefined) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  if (iss <= 0) return 0;

  const impact =
    scope === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;

  const exploitability = 8.22 * av * ac * pr * ui;
  const rawScore =
    scope === "U"
      ? Math.min(impact + exploitability, 10)
      : Math.min(1.08 * (impact + exploitability), 10);

  return roundUp1Decimal(rawScore);
}

function scoreToSeverity(score: number): VulnerabilitySeverity {
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "medium";
  if (score > 0) return "low";
  return "low";
}

function normalizeTextSeverity(raw: string | undefined): VulnerabilitySeverity | null {
  if (!raw) return null;
  const upper = raw.trim().toUpperCase();
  if (upper === "CRITICAL") return "critical";
  if (upper === "HIGH") return "high";
  if (upper === "MEDIUM" || upper === "MODERATE") return "medium";
  if (upper === "LOW") return "low";
  return null;
}

function extractSeverityAndScore(vuln: RawOsvVuln): {
  severity: VulnerabilitySeverity;
  cvssScore: number | null;
} {
  let cvssScore: number | null = null;
  if (Array.isArray(vuln.severity)) {
    for (const entry of vuln.severity) {
      if (!entry?.score) continue;
      const numeric = Number(entry.score);
      if (Number.isFinite(numeric) && numeric >= 0 && numeric <= 10) {
        cvssScore = cvssScore === null ? numeric : Math.max(cvssScore, numeric);
        continue;
      }
      const computed = calculateCvssV3BaseScore(entry.score);
      if (computed !== null) {
        cvssScore = cvssScore === null ? computed : Math.max(cvssScore, computed);
      }
    }
  }

  const dbSev = normalizeTextSeverity(vuln.database_specific?.severity);
  if (dbSev) {
    return { severity: dbSev, cvssScore };
  }

  if (Array.isArray(vuln.affected)) {
    for (const aff of vuln.affected) {
      const ecoSev = normalizeTextSeverity(aff?.ecosystem_specific?.severity);
      if (ecoSev) {
        return { severity: ecoSev, cvssScore };
      }
    }
  }

  if (cvssScore !== null) {
    return { severity: scoreToSeverity(cvssScore), cvssScore };
  }

  return { severity: "unknown", cvssScore: null };
}

function extractFixedVersions(
  vuln: RawOsvVuln,
  ecosystem?: Ecosystem,
  packageName?: string,
): string[] {
  const fixed = new Set<string>();
  const targetEco = ecosystem ? toOsvEcosystem(ecosystem).toLowerCase() : null;
  const targetName = packageName?.toLowerCase() ?? null;

  if (Array.isArray(vuln.affected)) {
    for (const aff of vuln.affected) {
      if (targetEco && aff?.package?.ecosystem) {
        if (aff.package.ecosystem.toLowerCase() !== targetEco) continue;
      }
      if (targetName && aff?.package?.name) {
        const affNorm = aff.package.name.toLowerCase().replace(/[-_.]+/g, "-");
        const targetNorm = targetName.replace(/[-_.]+/g, "-");
        if (affNorm !== targetNorm) continue;
      }
      if (Array.isArray(aff?.ranges)) {
        for (const range of aff.ranges) {
          if (Array.isArray(range?.events)) {
            for (const ev of range.events) {
              if (typeof ev?.fixed === "string" && ev.fixed.trim()) {
                fixed.add(ev.fixed.trim());
              }
            }
          }
        }
      }
    }
  }

  return [...fixed].sort(compareVersionStrings);
}

export function compareVersionStrings(a: string, b: string): number {
  const pa = a.replace(/^v/i, "").split(/[.-]/);
  const pb = b.replace(/^v/i, "").split(/[.-]/);
  const maxLen = Math.max(pa.length, pb.length);
  for (let i = 0; i < maxLen; i++) {
    const sa = pa[i] ?? "0";
    const sb = pb[i] ?? "0";
    const na = /^\d+$/.test(sa) ? Number(sa) : null;
    const nb = /^\d+$/.test(sb) ? Number(sb) : null;
    if (na !== null && nb !== null) {
      if (na !== nb) return na - nb;
    } else if (sa !== sb) {
      return sa < sb ? -1 : 1;
    }
  }
  return a < b ? -1 : a > b ? 1 : 0;
}

export function normalizeOsvVuln(
  vuln: RawOsvVuln,
  ecosystem?: Ecosystem,
  packageName?: string,
): VulnerabilityRecord {
  const { severity, cvssScore } = extractSeverityAndScore(vuln);
  const aliases = Array.isArray(vuln.aliases)
    ? [...new Set(vuln.aliases.filter((a): a is string => typeof a === "string"))].sort()
    : [];
  const fixedVersions = extractFixedVersions(vuln, ecosystem, packageName);
  const advisoryRef = Array.isArray(vuln.references)
    ? vuln.references.find((r) => r?.type === "ADVISORY" && typeof r.url === "string")?.url ??
      vuln.references.find((r) => typeof r?.url === "string")?.url ??
      null
    : null;

  return {
    id: vuln.id,
    aliases,
    severity,
    cvss_score: cvssScore,
    summary: (vuln.summary ?? vuln.details?.split(/\r?\n/)[0] ?? vuln.id).slice(0, 280),
    fixed_versions: fixedVersions,
    reference_url: advisoryRef ?? `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`,
  };
}

export function sortVulnerabilities(vulns: readonly VulnerabilityRecord[]): VulnerabilityRecord[] {
  return [...vulns].sort((a, b) => {
    const sevDiff = compareVulnerabilitySeverity(a.severity, b.severity);
    if (sevDiff !== 0) return sevDiff;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
}

export function countVulnerabilities(vulns: readonly VulnerabilityRecord[]): VulnerabilityCounts {
  const counts: VulnerabilityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
    total: vulns.length,
  };
  for (const v of vulns) {
    counts[v.severity]++;
  }
  return counts;
}

export function sumVulnerabilityCounts(items: readonly VulnerabilityCounts[]): VulnerabilityCounts {
  const total: VulnerabilityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
    total: 0,
  };
  for (const c of items) {
    total.critical += c.critical;
    total.high += c.high;
    total.medium += c.medium;
    total.low += c.low;
    total.unknown += c.unknown;
    total.total += c.total;
  }
  return total;
}

export function computeRecommendedUpgradeVersion(
  vulns: readonly VulnerabilityRecord[],
): string | null {
  const candidates: string[] = [];
  for (const v of vulns) {
    if (v.fixed_versions.length > 0) {
      // Pick the latest fixed version per vuln so we clear all branches
      candidates.push(v.fixed_versions[v.fixed_versions.length - 1]!);
    }
  }
  if (candidates.length === 0) return null;
  candidates.sort(compareVersionStrings);
  return candidates[candidates.length - 1] ?? null;
}

export interface SingleOsvResult {
  vulns: VulnerabilityRecord[];
  truncated: boolean;
}

export async function queryOsvSingleDetailed(
  ecosystem: Ecosystem,
  name: string,
  version: string | null | undefined,
  options: ToolExecutionOptions = {},
): Promise<SingleOsvResult> {
  const payload: Record<string, unknown> = {
    package: {
      ecosystem: toOsvEcosystem(ecosystem),
      name,
    },
  };
  if (version) {
    payload["version"] = version;
  }

  const res = await fetchAllowlistedJson<RawOsvQueryResponse>(OSV_QUERY_URL, {
    method: "POST",
    body: JSON.stringify(payload),
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs,
    retryBaseDelayMs: options.retryBaseDelayMs,
  });

  const rawVulns = Array.isArray(res.data?.vulns) ? res.data.vulns : [];
  const truncated =
    typeof res.data?.next_page_token === "string" && res.data.next_page_token.trim().length > 0;
  return {
    vulns: sortVulnerabilities(rawVulns.map((v) => normalizeOsvVuln(v, ecosystem, name))),
    truncated,
  };
}

export async function queryOsvSingle(
  ecosystem: Ecosystem,
  name: string,
  version: string | null | undefined,
  options: ToolExecutionOptions = {},
): Promise<VulnerabilityRecord[]> {
  const res = await queryOsvSingleDetailed(ecosystem, name, version, options);
  return res.vulns;
}

function isMinimalBatchStub(vuln: RawOsvVuln): boolean {
  return (
    vuln.summary === undefined &&
    vuln.severity === undefined &&
    vuln.database_specific === undefined &&
    vuln.affected === undefined
  );
}

export interface BatchOsvResult {
  perPackage: VulnerabilityRecord[][];
  unhydratedVulnIds: string[];
  failedHydrationVulnIds: string[];
  paginatedPackages: Array<{ ecosystem: Ecosystem; name: string; version: string | null }>;
}

export async function queryOsvBatch(
  tuples: readonly Array<{ ecosystem: Ecosystem; name: string; version?: string | null }>[number][],
  options: ToolExecutionOptions = {},
): Promise<BatchOsvResult> {
  if (tuples.length === 0) {
    return {
      perPackage: [],
      unhydratedVulnIds: [],
      failedHydrationVulnIds: [],
      paginatedPackages: [],
    };
  }

  const queries = tuples.map((t) => {
    const q: Record<string, unknown> = {
      package: {
        ecosystem: toOsvEcosystem(t.ecosystem),
        name: t.name,
      },
    };
    if (t.version) {
      q["version"] = t.version;
    }
    return q;
  });

  const batchRes = await fetchAllowlistedJson<RawOsvBatchResponse>(OSV_QUERYBATCH_URL, {
    method: "POST",
    body: JSON.stringify({ queries }),
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs,
    retryBaseDelayMs: options.retryBaseDelayMs,
  });

  if (!Array.isArray(batchRes.data?.results) || batchRes.data.results.length !== queries.length) {
    const got = Array.isArray(batchRes.data?.results)
      ? String(batchRes.data.results.length)
      : "non-array";
    throw new OperationalFetchError(
      `OSV querybatch returned malformed results array (expected ${queries.length}, got ${got})`,
      502,
    );
  }
  const rawResults = batchRes.data.results;

  // Detect paginated results (next_page_token) and identify minimal stubs needing hydration
  const paginatedPackages: Array<{ ecosystem: Ecosystem; name: string; version: string | null }> = [];
  const idsToHydrate = new Set<string>();
  for (let i = 0; i < rawResults.length; i++) {
    const r = rawResults[i];
    const tuple = tuples[i]!;
    if (typeof r?.next_page_token === "string" && r.next_page_token.trim().length > 0) {
      paginatedPackages.push({
        ecosystem: tuple.ecosystem,
        name: tuple.name,
        version: tuple.version ?? null,
      });
    }
    if (!Array.isArray(r?.vulns)) continue;
    for (const v of r.vulns) {
      if (v && typeof v.id === "string" && isMinimalBatchStub(v)) {
        idsToHydrate.add(v.id);
      }
    }
  }

  const sortedStubIds = [...idsToHydrate].sort();
  const hydrateIds = sortedStubIds.slice(0, MAX_ENRICHED_VULNS);
  const unhydratedVulnIds = sortedStubIds.slice(MAX_ENRICHED_VULNS);
  const failedHydrationVulnIds: string[] = [];

  const hydratedMap = new Map<string, RawOsvVuln>();
  if (hydrateIds.length > 0) {
    const hydrated = await mapWithConcurrency(hydrateIds, 8, async (id) => {
      try {
        const vulnRes = await fetchAllowlistedJson<RawOsvVuln>(
          `${OSV_VULN_URL_PREFIX}/${encodeURIComponent(id)}`,
          {
            method: "GET",
            fetchImpl: options.fetchImpl,
            timeoutMs: options.timeoutMs,
            retryBaseDelayMs: options.retryBaseDelayMs,
            allowNotFound: true,
          },
        );
        return { id, data: vulnRes.notFound ? null : vulnRes.data, failed: vulnRes.notFound };
      } catch (error) {
        if (error instanceof OperationalFetchError) {
          return { id, data: null, failed: true };
        }
        throw error;
      }
    });

    for (const entry of hydrated) {
      if (!entry.failed && entry.data && typeof entry.data.id === "string") {
        hydratedMap.set(entry.id, entry.data);
      } else {
        failedHydrationVulnIds.push(entry.id);
      }
    }
  }

  const perPackage: VulnerabilityRecord[][] = tuples.map((tuple, idx) => {
    const entry = rawResults[idx];
    const rawList = Array.isArray(entry?.vulns) ? entry.vulns : [];
    const normalized = rawList
      .filter((v): v is RawOsvVuln => Boolean(v && typeof v.id === "string"))
      .map((v) => {
        const full = hydratedMap.get(v.id) ?? v;
        return normalizeOsvVuln(full, tuple.ecosystem, tuple.name);
      });
    return sortVulnerabilities(normalized);
  });

  return {
    perPackage,
    unhydratedVulnIds,
    failedHydrationVulnIds: failedHydrationVulnIds.sort(),
    paginatedPackages,
  };
}
