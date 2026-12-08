import { assessLicense } from "../license.ts";
import { countVulnerabilities, queryOsvBatch } from "../osv.ts";
import { buildReceipt } from "../receipt.ts";
import {
  computeAgeDays,
  fetchDepsDevScorecard,
  fetchDepsDevVersionInfo,
  fetchRegistryMetadata,
} from "../registry.ts";
import { detectTyposquatting } from "../typosquat.ts";
import type {
  ComparedPackageEntry,
  ComparePackageHealthData,
  ComparePackageHealthInput,
  LicenseAssessment,
  NotTestedItem,
  PkgGuardFinding,
  PkgGuardReceiptV1,
  ScorecardSummary,
  ToolExecutionOptions,
  VulnerabilityCounts,
} from "../types.ts";

function computeHealthScore(params: {
  registryFound: boolean;
  vulnCounts: VulnerabilityCounts;
  deprecated: boolean;
  yanked: boolean;
  license: LicenseAssessment;
  latestAgeDays: number | null;
  scorecard: ScorecardSummary | null;
  typosquatSuspicious: boolean;
}): { score: number; breakdown: Record<string, number> } {
  if (!params.registryFound) {
    return {
      score: 0,
      breakdown: { base: 100, registry_not_found: -100 },
    };
  }

  const breakdown: Record<string, number> = { base: 100 };
  let score = 100;

  const critPenalty = -Math.min(70, params.vulnCounts.critical * 35);
  if (critPenalty !== 0) {
    breakdown["critical_vulns"] = critPenalty;
    score += critPenalty;
  }

  const highPenalty = -Math.min(50, params.vulnCounts.high * 20);
  if (highPenalty !== 0) {
    breakdown["high_vulns"] = highPenalty;
    score += highPenalty;
  }

  const medPenalty = -Math.min(24, params.vulnCounts.medium * 8);
  if (medPenalty !== 0) {
    breakdown["medium_vulns"] = medPenalty;
    score += medPenalty;
  }

  const lowUnknownPenalty = -Math.min(
    12,
    (params.vulnCounts.low + params.vulnCounts.unknown) * 3,
  );
  if (lowUnknownPenalty !== 0) {
    breakdown["low_unknown_vulns"] = lowUnknownPenalty;
    score += lowUnknownPenalty;
  }

  if (params.deprecated || params.yanked) {
    breakdown["deprecated_or_yanked"] = -30;
    score -= 30;
  }

  if (params.license.denied_by_policy) {
    breakdown["license_denied"] = -40;
    score -= 40;
  } else if (params.license.copyleft_warning) {
    breakdown["copyleft_license"] = -15;
    score -= 15;
  } else if (params.license.category === "unknown") {
    breakdown["license_unknown"] = -10;
    score -= 10;
  }

  if (params.typosquatSuspicious) {
    breakdown["typosquat_suspected"] = -35;
    score -= 35;
  }

  if (params.latestAgeDays !== null) {
    if (params.latestAgeDays > 730) {
      breakdown["release_staleness"] = -20;
      score -= 20;
    } else if (params.latestAgeDays > 365) {
      breakdown["release_staleness"] = -12;
      score -= 12;
    } else if (params.latestAgeDays > 180) {
      breakdown["release_staleness"] = -5;
      score -= 5;
    }
  }

  if (params.scorecard) {
    if (params.scorecard.overall_score >= 7.0) {
      breakdown["openssf_scorecard"] = 5;
      score += 5;
    } else if (params.scorecard.overall_score < 4.0) {
      breakdown["openssf_scorecard"] = -10;
      score -= 10;
    }
  }

  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  return { score: clamped, breakdown };
}

export async function comparePackageHealth(
  input: ComparePackageHealthInput,
  options: ToolExecutionOptions = {},
): Promise<PkgGuardReceiptV1<ComparePackageHealthData>> {
  const denyLicenses = input.deny_licenses ?? [];
  const timestampUtc = input.timestamp_utc ?? new Date().toISOString();

  const candidates = input.packages.map((p) => ({
    ecosystem: p.ecosystem,
    name: p.name.trim(),
    version: p.version?.trim() || undefined,
  }));

  const findings: PkgGuardFinding[] = [];
  const notTested: NotTestedItem[] = [
    {
      item: "Runtime benchmarks, bundle size, and API ergonomics",
      reason:
        "Deterministic supply-chain health scoring compares OSV vulnerabilities, license compatibility, release recency, deprecation/yanked status, typosquatting, and OpenSSF Scorecard only.",
    },
  ];

  // 1. Fetch registry metadata for all 2..5 candidates in parallel
  const metas = await Promise.all(
    candidates.map((c) => fetchRegistryMetadata(c.ecosystem, c.name, c.version, options)),
  );

  // 2. Single batched OSV query across all found candidates
  const osvTargets = metas
    .map((m, idx) => ({ m, idx }))
    .filter((entry) => entry.m.registryStatus !== "package_not_found");

  const osvMap = new Map<number, ReturnType<typeof countVulnerabilities>>();
  let hasOsvPartialCoverage = false;
  if (osvTargets.length > 0) {
    const batch = await queryOsvBatch(
      osvTargets.map((entry) => ({
        ecosystem: entry.m.ecosystem,
        name: entry.m.name,
        version: entry.m.resolvedVersion,
      })),
      options,
    );
    if (batch.unhydratedVulnIds.length > 0) {
      hasOsvPartialCoverage = true;
      notTested.push({
        item: `${batch.unhydratedVulnIds.length} overflow OSV advisory detail record(s)`,
        reason:
          "Exceeded per-call cap of 50 unique /v1/vulns detail hydrations; those IDs retain stub severity 'unknown'.",
      });
    }
    if (batch.failedHydrationVulnIds.length > 0) {
      hasOsvPartialCoverage = true;
      notTested.push({
        item: `${batch.failedHydrationVulnIds.length} failed OSV advisory detail hydration(s)`,
        reason: `Could not hydrate full OSV details from /v1/vulns for: ${batch.failedHydrationVulnIds.join(", ")}.`,
      });
    }
    if (batch.paginatedPackages.length > 0) {
      hasOsvPartialCoverage = true;
      const pkgList = batch.paginatedPackages
        .map((p) => (p.version ? `${p.ecosystem}:${p.name}@${p.version}` : `${p.ecosystem}:${p.name}`))
        .join(", ");
      notTested.push({
        item: `Truncated OSV querybatch results (${batch.paginatedPackages.length} package(s))`,
        reason: `api.osv.dev/v1/querybatch returned next_page_token for ${pkgList}; additional advisories were not fetched.`,
      });
    }
    for (let i = 0; i < osvTargets.length; i++) {
      osvMap.set(osvTargets[i]!.idx, countVulnerabilities(batch.perPackage[i] ?? []));
    }
  }

  // 3. Fetch deps.dev version info + OpenSSF Scorecard in parallel for found candidates
  const depsAndScorecards = await Promise.all(
    metas.map(async (meta) => {
      if (meta.registryStatus !== "found" || !meta.resolvedVersion) {
        return { depsDev: null, scorecard: null as ScorecardSummary | null };
      }
      const depsDev = await fetchDepsDevVersionInfo(
        meta.ecosystem,
        meta.name,
        meta.resolvedVersion,
        options,
      );
      let scorecard: ScorecardSummary | null = null;
      if (depsDev?.sourceProjectId) {
        scorecard = await fetchDepsDevScorecard(depsDev.sourceProjectId, options);
      }
      if (!scorecard) {
        notTested.push({
          item: `OpenSSF Scorecard (${meta.ecosystem}:${meta.name})`,
          reason: depsDev?.sourceProjectId
            ? `No Scorecard record returned by api.deps.dev/v3 for '${depsDev.sourceProjectId}'.`
            : "Package version or linked source repository not indexed by api.deps.dev/v3.",
        });
      }
      return { depsDev, scorecard };
    }),
  );

  // 4. Score each candidate
  const entries: Omit<ComparedPackageEntry, "rank">[] = metas.map((meta, idx) => {
    const { depsDev, scorecard } = depsAndScorecards[idx]!;
    const vulnCounts = osvMap.get(idx) ?? {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      unknown: 0,
      total: 0,
    };

    const depsDevLicense =
      depsDev && depsDev.licenses.length > 0 ? depsDev.licenses.join(" OR ") : null;
    const license = assessLicense(
      meta.rawLicense,
      denyLicenses,
      meta.spdxFallback ?? depsDevLicense,
    );

    const latestPublishedAt = meta.latestPublishedAt ?? meta.publishedAt ?? depsDev?.publishedAt ?? null;
    const latestAgeDays = computeAgeDays(latestPublishedAt, timestampUtc);
    const typosquat = detectTyposquatting(meta.ecosystem, meta.name);
    const locator = meta.resolvedVersion
      ? `${meta.ecosystem}:${meta.name}@${meta.resolvedVersion}`
      : `${meta.ecosystem}:${meta.name}`;

    const { score, breakdown } = computeHealthScore({
      registryFound: meta.registryStatus === "found",
      vulnCounts,
      deprecated: meta.deprecated,
      yanked: meta.yanked,
      license,
      latestAgeDays,
      scorecard,
      typosquatSuspicious: typosquat.suspicious,
    });

    if (meta.registryStatus === "package_not_found") {
      findings.push({
        id: `PACKAGE_NOT_FOUND:${meta.ecosystem}:${meta.name}`,
        severity: "error",
        locator,
        message: `Candidate package '${meta.name}' was not found on ${meta.ecosystem}.`,
        remediation: "Exclude this candidate or verify the exact package name.",
      });
    } else if (meta.registryStatus === "version_not_found") {
      findings.push({
        id: `VERSION_NOT_FOUND:${meta.ecosystem}:${meta.name}@${meta.resolvedVersion ?? ""}`,
        severity: "error",
        locator,
        message: `Candidate version '${meta.resolvedVersion}' of '${meta.name}' was not found on ${meta.ecosystem}.`,
        remediation: meta.latestStableVersion
          ? `Compare against latest stable release '${meta.latestStableVersion}'.`
          : "Verify available versions.",
      });
    }

    if (vulnCounts.critical > 0 || vulnCounts.high > 0) {
      findings.push({
        id: `CANDIDATE_VULNERABLE:${meta.ecosystem}:${meta.name}`,
        severity: "warning",
        locator,
        message: `Candidate '${meta.name}' has ${vulnCounts.critical} critical and ${vulnCounts.high} high OSV vulnerabilities.`,
        remediation: "Prefer a candidate without unpatched critical/high advisories.",
      });
    }

    if (vulnCounts.unknown > 0) {
      hasOsvPartialCoverage = true;
      findings.push({
        id: `CANDIDATE_UNRATED_VULNERABILITY:${meta.ecosystem}:${meta.name}`,
        severity: "warning",
        locator,
        message: `Candidate '${meta.name}' has ${vulnCounts.unknown} unrated (unknown severity) OSV advisory(ies).`,
        remediation: "Inspect unrated advisories manually before adopting this candidate.",
      });
      notTested.push({
        item: `${vulnCounts.unknown} unrated (unknown severity) OSV advisory(ies) for ${meta.ecosystem}:${meta.name}`,
        reason:
          "Advisories without CVSS or ecosystem severity ratings could not be weighted at their true severity; manual review required.",
      });
    }

    if (meta.deprecated || meta.yanked) {
      findings.push({
        id: `CANDIDATE_UNMAINTAINED:${meta.ecosystem}:${meta.name}`,
        severity: "warning",
        locator,
        message: meta.deprecationReason ?? meta.yankedReason ?? `Candidate '${meta.name}' is deprecated or yanked.`,
        remediation: "Avoid deprecated or yanked packages for new dependencies.",
      });
    }

    if (license.denied_by_policy) {
      findings.push({
        id: `LICENSE_DENIED:${meta.ecosystem}:${meta.name}`,
        severity: "warning",
        locator,
        message: `Candidate '${meta.name}' license '${license.spdx}' is denied by policy (${license.matched_denied.join(", ")}).`,
        remediation: "Choose a candidate with a compliant license.",
      });
    }

    if (typosquat.suspicious) {
      findings.push({
        id: `TYPOSQUAT_SUSPECTED:${meta.ecosystem}:${meta.name}`,
        severity: "warning",
        locator,
        message: `Candidate '${meta.name}' closely resembles popular package '${typosquat.closest_matches[0]!.package}'.`,
        remediation: "Verify package spelling before selecting this candidate.",
      });
    }

    return {
      ecosystem: meta.ecosystem,
      name: meta.name,
      resolved_version: meta.resolvedVersion,
      latest_stable_version: meta.latestStableVersion,
      registry_status: meta.registryStatus,
      health_score: score,
      score_breakdown: breakdown,
      vulnerability_counts: vulnCounts,
      license,
      latest_published_at: latestPublishedAt,
      latest_age_days: latestAgeDays,
      deprecated: meta.deprecated,
      yanked: meta.yanked,
      scorecard,
      typosquatting_suspicious: typosquat.suspicious,
    };
  });

  // 5. Deterministic ranking
  entries.sort((a, b) => {
    if (b.health_score !== a.health_score) return b.health_score - a.health_score;
    const chA = a.vulnerability_counts.critical + a.vulnerability_counts.high;
    const chB = b.vulnerability_counts.critical + b.vulnerability_counts.high;
    if (chA !== chB) return chA - chB;
    if (a.vulnerability_counts.total !== b.vulnerability_counts.total) {
      return a.vulnerability_counts.total - b.vulnerability_counts.total;
    }
    const depA = a.deprecated || a.yanked ? 1 : 0;
    const depB = b.deprecated || b.yanked ? 1 : 0;
    if (depA !== depB) return depA - depB;
    const scA = a.scorecard?.overall_score ?? -1;
    const scB = b.scorecard?.overall_score ?? -1;
    if (scB !== scA) return scB - scA;
    const ageA = a.latest_age_days ?? Number.MAX_SAFE_INTEGER;
    const ageB = b.latest_age_days ?? Number.MAX_SAFE_INTEGER;
    if (ageA !== ageB) return ageA - ageB;
    const keyA = `${a.ecosystem}:${a.name}`;
    const keyB = `${b.ecosystem}:${b.name}`;
    return keyA < keyB ? -1 : keyA > keyB ? 1 : 0;
  });

  const rankedPackages: ComparedPackageEntry[] = entries.map((entry, idx) => ({
    rank: idx + 1,
    ...entry,
  }));

  const top = rankedPackages[0]!;
  const recommended =
    top.registry_status === "found" && top.health_score > 0
      ? {
          ecosystem: top.ecosystem,
          name: top.name,
          health_score: top.health_score,
          reason: `Highest deterministic health score (${top.health_score}/100) with ${top.vulnerability_counts.critical + top.vulnerability_counts.high} critical/high vulnerabilities, license ${top.license.spdx ?? "unknown"}${top.scorecard ? `, OpenSSF Scorecard ${top.scorecard.overall_score}/10` : ""}.`,
        }
      : null;

  const comparisonTable = rankedPackages.map((p) => ({
    rank: p.rank,
    package: `${p.ecosystem}:${p.name}`,
    health_score: p.health_score,
    latest_version: p.latest_stable_version,
    latest_age_days: p.latest_age_days,
    critical_high_vulns: p.vulnerability_counts.critical + p.vulnerability_counts.high,
    total_vulns: p.vulnerability_counts.total,
    license: p.license.spdx ?? "unknown",
    copyleft_warning: p.license.copyleft_warning,
    deprecated_or_yanked: p.deprecated || p.yanked,
    scorecard_score: p.scorecard?.overall_score ?? null,
  }));

  const allMissing = rankedPackages.every((p) => p.registry_status !== "found");
  const data: ComparePackageHealthData = {
    total_compared: rankedPackages.length,
    recommended,
    ranked_packages: rankedPackages,
    comparison_table: comparisonTable,
  };

  const summary = recommended
    ? `Compared ${rankedPackages.length} candidate packages; top-ranked is ${recommended.ecosystem}:${recommended.name} (${recommended.health_score}/100).`
    : `Compared ${rankedPackages.length} candidate packages; no healthy registry package could be recommended.`;

  return buildReceipt({
    tool: "compare_package_health",
    target: {
      packages: candidates,
      deny_licenses: [...denyLicenses].sort(),
    },
    status: allMissing
      ? "fail"
      : findings.some((f) => f.severity === "error") || hasOsvPartialCoverage
        ? "partial"
        : "pass",
    summary,
    data,
    findings,
    notTested,
    baselineInput: input,
    timestampUtc,
  });
}
