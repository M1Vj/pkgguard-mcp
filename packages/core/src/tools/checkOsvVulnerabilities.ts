import {
  compareVulnerabilitySeverity,
  computeRecommendedUpgradeVersion,
  countVulnerabilities,
  queryOsvBatch,
  severityMeetsThreshold,
  sumVulnerabilityCounts,
} from "../osv.ts";
import { buildReceipt } from "../receipt.ts";
import type {
  CheckOsvVulnerabilitiesData,
  CheckOsvVulnerabilitiesInput,
  FailOnSeverity,
  NotTestedItem,
  OsvPackageResult,
  PkgGuardFinding,
  PkgGuardReceiptV1,
  ToolExecutionOptions,
  UpgradeRecommendation,
  VulnerabilitySeverity,
} from "../types.ts";

export async function checkOsvVulnerabilities(
  input: CheckOsvVulnerabilitiesInput,
  options: ToolExecutionOptions = {},
): Promise<PkgGuardReceiptV1<CheckOsvVulnerabilitiesData>> {
  const failOnSeverity: FailOnSeverity = input.fail_on_severity ?? "high";
  const timestampUtc = input.timestamp_utc ?? new Date().toISOString();

  const normalizedTuples = input.packages.map((p) => ({
    ecosystem: p.ecosystem,
    name: p.name.trim(),
    version: p.version.trim(),
  }));

  const batchResult = await queryOsvBatch(normalizedTuples, options);

  const findings: PkgGuardFinding[] = [];
  const results: OsvPackageResult[] = [];
  const upgradeRecommendations: UpgradeRecommendation[] = [];
  const notTested: NotTestedItem[] = [
    {
      item: "Transitive dependency graph & license metadata",
      reason:
        "check_osv_vulnerabilities queries api.osv.dev/v1/querybatch directly for supplied exact version tuples only.",
    },
  ];

  let hasPartialCoverage = false;
  if (batchResult.unhydratedVulnIds.length > 0) {
    hasPartialCoverage = true;
    notTested.push({
      item: `${batchResult.unhydratedVulnIds.length} overflow OSV advisory detail record(s)`,
      reason:
        "Exceeded per-call cap of 50 unique /v1/vulns detail hydrations; those IDs retain stub severity 'unknown'.",
    });
  }
  if (batchResult.failedHydrationVulnIds.length > 0) {
    hasPartialCoverage = true;
    notTested.push({
      item: `${batchResult.failedHydrationVulnIds.length} failed OSV advisory detail hydration(s)`,
      reason: `Could not hydrate full OSV details from /v1/vulns for: ${batchResult.failedHydrationVulnIds.join(", ")}.`,
    });
  }
  if (batchResult.paginatedPackages.length > 0) {
    hasPartialCoverage = true;
    const pkgList = batchResult.paginatedPackages
      .map((p) => (p.version ? `${p.ecosystem}:${p.name}@${p.version}` : `${p.ecosystem}:${p.name}`))
      .join(", ");
    notTested.push({
      item: `Truncated OSV querybatch results (${batchResult.paginatedPackages.length} package(s))`,
      reason: `api.osv.dev/v1/querybatch returned next_page_token for ${pkgList}; additional advisories were not fetched.`,
    });
  }

  let vulnerablePackages = 0;

  for (let i = 0; i < normalizedTuples.length; i++) {
    const pkg = normalizedTuples[i]!;
    const vulns = batchResult.perPackage[i] ?? [];
    const counts = countVulnerabilities(vulns);
    const recommendedUpgrade = computeRecommendedUpgradeVersion(vulns);
    const locator = `${pkg.ecosystem}:${pkg.name}@${pkg.version}`;

    if (vulns.length > 0) {
      vulnerablePackages++;
    }

    results.push({
      ecosystem: pkg.ecosystem,
      name: pkg.name,
      version: pkg.version,
      vulnerabilities: vulns,
      vulnerability_counts: counts,
      recommended_upgrade_version: recommendedUpgrade,
    });

    if (recommendedUpgrade && vulns.length > 0) {
      const fixableIds = vulns
        .filter((v) => v.fixed_versions.length > 0)
        .map((v) => v.id)
        .sort();
      const sortedBySev = [...vulns].sort((a, b) =>
        compareVulnerabilitySeverity(a.severity, b.severity),
      );
      const highestSeverity: VulnerabilitySeverity = sortedBySev[0]?.severity ?? "unknown";
      upgradeRecommendations.push({
        ecosystem: pkg.ecosystem,
        name: pkg.name,
        current_version: pkg.version,
        recommended_version: recommendedUpgrade,
        fixes_vuln_ids: fixableIds,
        highest_severity: highestSeverity,
      });
    }

    for (const vuln of vulns) {
      const isError = severityMeetsThreshold(vuln.severity, failOnSeverity);
      const aliasText = vuln.aliases.length > 0 ? ` (${vuln.aliases.join(", ")})` : "";
      findings.push({
        id: `VULN:${vuln.id}:${pkg.ecosystem}:${pkg.name}@${pkg.version}`,
        severity: isError ? "error" : "warning",
        locator,
        message: `[${vuln.severity.toUpperCase()}] ${vuln.id}${aliasText}: ${vuln.summary}`,
        remediation:
          vuln.fixed_versions.length > 0
            ? `Upgrade ${pkg.name} from ${pkg.version} to >= ${vuln.fixed_versions[vuln.fixed_versions.length - 1]}.`
            : `Review advisory ${vuln.reference_url ?? vuln.id} for mitigations.`,
      });
    }
  }

  upgradeRecommendations.sort((a, b) => {
    const sevDiff = compareVulnerabilitySeverity(a.highest_severity, b.highest_severity);
    if (sevDiff !== 0) return sevDiff;
    const keyA = `${a.ecosystem}:${a.name}@${a.current_version}`;
    const keyB = `${b.ecosystem}:${b.name}@${b.current_version}`;
    return keyA < keyB ? -1 : keyA > keyB ? 1 : 0;
  });

  const totalCounts = sumVulnerabilityCounts(results.map((r) => r.vulnerability_counts));
  if (totalCounts.unknown > 0) {
    hasPartialCoverage = true;
    notTested.push({
      item: `${totalCounts.unknown} unrated (unknown severity) OSV advisory(ies)`,
      reason:
        "Advisories without CVSS or ecosystem severity ratings cannot be assumed below fail_on_severity threshold; manual review required.",
    });
  }
  const errorCount = findings.filter((f) => f.severity === "error").length;

  const data: CheckOsvVulnerabilitiesData = {
    total_packages: normalizedTuples.length,
    vulnerable_packages: vulnerablePackages,
    fail_on_severity: failOnSeverity,
    vulnerability_counts: totalCounts,
    results,
    upgrade_recommendations: upgradeRecommendations,
  };

  const summary =
    totalCounts.total === 0 && !hasPartialCoverage
      ? `Checked ${normalizedTuples.length} package(s) via OSV batch: 0 known vulnerabilities found.`
      : `Checked ${normalizedTuples.length} package(s) via OSV batch: ${totalCounts.total} vulnerability(ies) across ${vulnerablePackages} package(s) (${totalCounts.critical} critical, ${totalCounts.high} high, ${totalCounts.medium} medium, ${totalCounts.low} low, ${totalCounts.unknown} unknown; ${errorCount} failing threshold '${failOnSeverity}'${hasPartialCoverage && errorCount === 0 ? "; partial coverage" : ""}).`;

  return buildReceipt({
    tool: "check_osv_vulnerabilities",
    target: {
      packages: normalizedTuples,
      fail_on_severity: failOnSeverity,
    },
    hasPartialFailure: hasPartialCoverage,
    summary,
    data,
    findings,
    notTested,
    baselineInput: input,
    timestampUtc,
  });
}
