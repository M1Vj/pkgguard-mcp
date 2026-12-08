import { assessLicense } from "../license.ts";
import { parseManifest } from "../manifests.ts";
import {
  computeRecommendedUpgradeVersion,
  countVulnerabilities,
  queryOsvBatch,
  severityMeetsThreshold,
  sumVulnerabilityCounts,
} from "../osv.ts";
import { buildReceipt } from "../receipt.ts";
import {
  fetchDepsDevVersionInfo,
  fetchRegistryMetadata,
} from "../registry.ts";
import { detectTyposquatting } from "../typosquat.ts";
import { mapWithConcurrency } from "../upstream.ts";
import type {
  AuditManifestSbomData,
  AuditManifestSbomInput,
  FailOnSeverity,
  LicenseAssessment,
  NotTestedItem,
  PkgGuardFinding,
  PkgGuardReceiptV1,
  SbomDependencyAudit,
  ToolExecutionOptions,
  VulnerabilityRecord,
} from "../types.ts";

export async function auditManifestSbom(
  input: AuditManifestSbomInput,
  options: ToolExecutionOptions = {},
): Promise<PkgGuardReceiptV1<AuditManifestSbomData>> {
  const includeDev = input.include_dev_dependencies ?? true;
  const checkLicenses = input.check_licenses ?? true;
  const denyLicenses = input.deny_licenses ?? [];
  const failOnSeverity: FailOnSeverity = input.fail_on_severity ?? "high";
  const timestampUtc = input.timestamp_utc ?? new Date().toISOString();

  const parsed = parseManifest(input.manifest_type, input.manifest_content, includeDev);
  const findings: PkgGuardFinding[] = [];
  const notTested: NotTestedItem[] = [
    {
      item: "Transitive lockfile dependency tree",
      reason:
        "Audits direct dependencies declared in the supplied manifest only; transitive lockfile resolution is not performed.",
    },
  ];

  let hasPartialCoverage = parsed.skipped.length > 0;
  for (const skip of parsed.skipped) {
    notTested.push({ item: skip.item, reason: skip.reason });
  }

  if (!checkLicenses) {
    notTested.push({
      item: "Dependency SPDX license policy checks",
      reason: "Disabled by caller (check_licenses: false).",
    });
  }

  // 1. Single batched OSV query across exact-pinned dependencies ONLY (never guess from unpinned ranges)
  const osvCandidates = parsed.dependencies
    .map((dep, idx) => ({ dep, idx }))
    .filter((entry) => entry.dep.pinStatus === "pinned" && entry.dep.resolvedVersion !== null);

  const unpinnedCount = parsed.dependencies.filter((dep) => dep.pinStatus === "unpinned").length;
  if (unpinnedCount > 0) {
    hasPartialCoverage = true;
  }

  const osvVulnsByDepIndex = new Map<number, VulnerabilityRecord[]>();
  if (osvCandidates.length > 0) {
    const batch = await queryOsvBatch(
      osvCandidates.map((c) => ({
        ecosystem: c.dep.ecosystem,
        name: c.dep.name,
        version: c.dep.resolvedVersion,
      })),
      options,
    );

    if (batch.unhydratedVulnIds.length > 0) {
      hasPartialCoverage = true;
      notTested.push({
        item: `${batch.unhydratedVulnIds.length} overflow OSV advisory detail record(s)`,
        reason:
          "Exceeded per-call cap of 50 unique /v1/vulns detail hydrations; those IDs retain stub severity 'unknown'.",
      });
    }

    if (batch.failedHydrationVulnIds.length > 0) {
      hasPartialCoverage = true;
      notTested.push({
        item: `${batch.failedHydrationVulnIds.length} failed OSV advisory detail hydration(s)`,
        reason: `Could not hydrate full OSV details from /v1/vulns for: ${batch.failedHydrationVulnIds.join(", ")}.`,
      });
    }

    if (batch.paginatedPackages.length > 0) {
      hasPartialCoverage = true;
      const pkgList = batch.paginatedPackages
        .map((p) => (p.version ? `${p.ecosystem}:${p.name}@${p.version}` : `${p.ecosystem}:${p.name}`))
        .join(", ");
      notTested.push({
        item: `Truncated OSV querybatch results (${batch.paginatedPackages.length} package(s))`,
        reason: `api.osv.dev/v1/querybatch returned next_page_token for ${pkgList}; additional advisories were not fetched.`,
      });
    }

    for (let i = 0; i < osvCandidates.length; i++) {
      osvVulnsByDepIndex.set(osvCandidates[i]!.idx, batch.perPackage[i] ?? []);
    }
  }

  // 2. Bounded registry/deps.dev license resolution (concurrency 8)
  const licensesByDepIndex = new Map<number, LicenseAssessment>();
  if (checkLicenses && parsed.dependencies.length > 0) {
    const licenseCandidates = parsed.dependencies
      .map((dep, idx) => ({ dep, idx }))
      .filter((entry) => !entry.dep.isNonRegistry);

    const licenseResults = await mapWithConcurrency(
      licenseCandidates,
      8,
      async ({ dep, idx }) => {
        let rawLicense: string | null = null;
        let spdxFallback: string | null = null;

        if (dep.resolvedVersion) {
          const depsDev = await fetchDepsDevVersionInfo(
            dep.ecosystem,
            dep.name,
            dep.resolvedVersion,
            options,
          );
          if (depsDev && depsDev.licenses.length > 0) {
            rawLicense = depsDev.licenses.join(" OR ");
          }
        }

        // Fall back to official registry metadata if deps.dev had no license
        if (!rawLicense) {
          const reg = await fetchRegistryMetadata(
            dep.ecosystem,
            dep.name,
            dep.resolvedVersion ?? undefined,
            options,
          );
          rawLicense = reg.rawLicense;
          spdxFallback = reg.spdxFallback;
        }

        const assessment = assessLicense(rawLicense, denyLicenses, spdxFallback);
        return { idx, assessment };
      },
    );

    for (const item of licenseResults) {
      licensesByDepIndex.set(item.idx, item.assessment);
    }
  }

  // 3. Assemble per-dependency audits & findings
  const licenseSummary = {
    permissive: 0,
    weak_copyleft: 0,
    strong_copyleft: 0,
    network_copyleft: 0,
    proprietary: 0,
    unknown: 0,
    denied: 0,
  };

  const auditedDependencies: SbomDependencyAudit[] = [];

  for (let i = 0; i < parsed.dependencies.length; i++) {
    const dep = parsed.dependencies[i]!;
    const vulns = osvVulnsByDepIndex.get(i) ?? [];
    const vulnCounts = countVulnerabilities(vulns);
    const recommendedUpgrade = computeRecommendedUpgradeVersion(vulns);
    const license = licensesByDepIndex.get(i) ?? null;
    const typosquatting = detectTyposquatting(dep.ecosystem, dep.name);
    const locator = dep.resolvedVersion
      ? `${dep.ecosystem}:${dep.name}@${dep.resolvedVersion}`
      : `${dep.ecosystem}:${dep.name}`;

    if (license) {
      if (license.category === "permissive") licenseSummary.permissive++;
      else if (license.category === "weak-copyleft") licenseSummary.weak_copyleft++;
      else if (license.category === "strong-copyleft") licenseSummary.strong_copyleft++;
      else if (license.category === "network-copyleft") licenseSummary.network_copyleft++;
      else if (license.category === "proprietary") licenseSummary.proprietary++;
      else licenseSummary.unknown++;

      if (license.denied_by_policy) {
        licenseSummary.denied++;
        findings.push({
          id: `LICENSE_DENIED:${dep.ecosystem}:${dep.name}`,
          severity: "error",
          locator,
          message: `Dependency '${dep.name}' license '${license.spdx ?? license.raw ?? "unknown"}' is denied by policy (${license.matched_denied.join(", ")}).`,
          remediation: "Replace the dependency with a policy-compliant package or document a legal waiver.",
        });
      } else if (license.copyleft_warning) {
        findings.push({
          id: `COPYLEFT_LICENSE:${dep.ecosystem}:${dep.name}`,
          severity: "warning",
          locator,
          message: `Dependency '${dep.name}' uses ${license.category} license '${license.spdx}'.`,
          remediation: "Review copyleft obligations for distribution/SaaS usage.",
        });
      }
    }

    if (typosquatting.suspicious) {
      const top = typosquatting.closest_matches[0]!;
      findings.push({
        id: `TYPOSQUAT_SUSPECTED:${dep.ecosystem}:${dep.name}`,
        severity: "warning",
        locator,
        message: `Manifest dependency '${dep.name}' closely resembles popular ${dep.ecosystem} package '${top.package}' (${top.reason}, distance=${top.distance}).`,
        remediation: `Verify '${dep.name}' in ${input.manifest_type} is not a typo of '${top.package}'.`,
      });
    }

    for (const vuln of vulns) {
      const isError = severityMeetsThreshold(vuln.severity, failOnSeverity);
      const aliasText = vuln.aliases.length > 0 ? ` (${vuln.aliases.join(", ")})` : "";
      findings.push({
        id: `VULN:${vuln.id}:${dep.ecosystem}:${dep.name}`,
        severity: isError ? "error" : "warning",
        locator,
        message: `[${vuln.severity.toUpperCase()}] ${vuln.id}${aliasText}: ${vuln.summary}`,
        remediation:
          vuln.fixed_versions.length > 0
            ? `Upgrade '${dep.name}' to >= ${vuln.fixed_versions[vuln.fixed_versions.length - 1]}.`
            : `Review advisory ${vuln.reference_url ?? vuln.id} for mitigations.`,
      });
    }

    auditedDependencies.push({
      ecosystem: dep.ecosystem,
      name: dep.name,
      specifier: dep.specifier,
      resolved_version: dep.resolvedVersion,
      pin_status: dep.pinStatus,
      section: dep.section,
      license,
      vulnerabilities: vulns,
      vulnerability_counts: vulnCounts,
      recommended_upgrade_version: recommendedUpgrade,
      typosquatting,
    });
  }

  const totalVulnCounts = sumVulnerabilityCounts(
    auditedDependencies.map((d) => d.vulnerability_counts),
  );
  if (totalVulnCounts.unknown > 0) {
    hasPartialCoverage = true;
    notTested.push({
      item: `${totalVulnCounts.unknown} unrated (unknown severity) OSV advisory(ies)`,
      reason:
        "Advisories without CVSS or ecosystem severity ratings cannot be assumed below fail_on_severity threshold; manual review required.",
    });
  }

  const errorCount = findings.filter((f) => f.severity === "error").length;

  const data: AuditManifestSbomData = {
    manifest_type: input.manifest_type,
    ecosystem: parsed.ecosystem,
    total_dependencies: parsed.dependencies.length,
    audited_dependencies: osvCandidates.length,
    unpinned_dependencies: unpinnedCount,
    skipped_dependencies: parsed.skipped.length,
    deny_licenses: [...denyLicenses],
    fail_on_severity: failOnSeverity,
    vulnerability_counts: totalVulnCounts,
    license_summary: licenseSummary,
    dependencies: auditedDependencies,
  };

  const summary =
    errorCount > 0
      ? `SBOM compliance failed for ${input.manifest_type}: ${totalVulnCounts.total} advisory(ies) (${totalVulnCounts.critical} critical, ${totalVulnCounts.high} high), ${licenseSummary.denied} denied license(s), ${errorCount} failing finding(s).`
      : hasPartialCoverage
        ? `SBOM compliance partial for ${input.manifest_type}: ${parsed.dependencies.length} dependency(ies) parsed (${osvCandidates.length} exact-pinned OSV-audited, ${unpinnedCount} unpinned), ${totalVulnCounts.total} advisory(ies) (${totalVulnCounts.unknown} unrated), ${licenseSummary.denied} denied license(s).`
        : `SBOM compliance passed for ${input.manifest_type}: ${parsed.dependencies.length} dependency(ies) parsed (${osvCandidates.length} OSV-audited), ${totalVulnCounts.total} advisory(ies), ${licenseSummary.denied} denied license(s).`;

  return buildReceipt({
    tool: "audit_manifest_sbom",
    target: {
      manifest_type: input.manifest_type,
      manifest_content: input.manifest_content,
      include_dev_dependencies: includeDev,
      check_licenses: checkLicenses,
      deny_licenses: [...denyLicenses].sort(),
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
