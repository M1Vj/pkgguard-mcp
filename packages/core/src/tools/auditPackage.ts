import { assessLicense } from "../license.ts";
import {
  countVulnerabilities,
  queryOsvSingleDetailed,
  severityMeetsThreshold,
} from "../osv.ts";
import { buildReceipt } from "../receipt.ts";
import {
  computeAgeDays,
  fetchDepsDevScorecard,
  fetchDepsDevVersionInfo,
  fetchRegistryMetadata,
} from "../registry.ts";
import { detectTyposquatting } from "../typosquat.ts";
import type {
  AuditPackageData,
  AuditPackageInput,
  FailOnSeverity,
  NotTestedItem,
  PkgGuardFinding,
  PkgGuardReceiptV1,
  ScorecardSummary,
  ToolExecutionOptions,
} from "../types.ts";

export async function auditPackage(
  input: AuditPackageInput,
  options: ToolExecutionOptions = {},
): Promise<PkgGuardReceiptV1<AuditPackageData>> {
  const ecosystem = input.ecosystem;
  const name = input.name.trim();
  const requestedVersion = input.version?.trim() || undefined;
  const denyLicenses = input.deny_licenses ?? [];
  const includeScorecard = input.include_scorecard ?? true;
  const failOnSeverity: FailOnSeverity = input.fail_on_severity ?? "high";
  const timestampUtc = input.timestamp_utc ?? new Date().toISOString();

  const findings: PkgGuardFinding[] = [];
  const notTested: NotTestedItem[] = [
    {
      item: "Package tarball source code & install scripts",
      reason:
        "Deterministic metadata, OSV advisory, deps.dev, and typosquatting audit only; archive contents and postinstall scripts are not executed or scanned.",
    },
  ];

  // 1. Offline deterministic typosquatting check against bundled top-200
  const typosquatting = detectTyposquatting(ecosystem, name);

  // 2. Registry metadata lookup
  const meta = await fetchRegistryMetadata(ecosystem, name, requestedVersion, options);
  const resolvedVersion = meta.resolvedVersion;
  const locator = resolvedVersion ? `${ecosystem}:${name}@${resolvedVersion}` : `${ecosystem}:${name}`;

  if (meta.registryStatus === "package_not_found") {
    findings.push({
      id: `PACKAGE_NOT_FOUND:${ecosystem}:${name}`,
      severity: "error",
      locator,
      message: `Package '${name}' was not found on the official ${ecosystem} registry (possible hallucinated or unpublished package).`,
      remediation: "Verify the exact package name on the official registry before installing.",
    });
  } else if (meta.registryStatus === "version_not_found") {
    findings.push({
      id: `VERSION_NOT_FOUND:${ecosystem}:${name}@${requestedVersion ?? ""}`,
      severity: "error",
      locator,
      message: `Version '${requestedVersion}' of '${name}' was not found on ${ecosystem} (latest stable: ${meta.latestStableVersion ?? "unknown"}).`,
      remediation: meta.latestStableVersion
        ? `Pin an existing release such as '${meta.latestStableVersion}'.`
        : "Check available versions on the official registry.",
    });
  }

  // 3. Query OSV and deps.dev in parallel when package exists (or OSV-only when version known)
  const shouldQueryDepsDev = meta.registryStatus === "found" && Boolean(resolvedVersion);
  const [osvResult, depsDevInfo] = await Promise.all([
    meta.registryStatus === "package_not_found"
      ? Promise.resolve({ vulns: [], truncated: false })
      : queryOsvSingleDetailed(
          ecosystem,
          name,
          meta.registryStatus === "found" ? resolvedVersion : requestedVersion,
          options,
        ),
    shouldQueryDepsDev
      ? fetchDepsDevVersionInfo(ecosystem, name, resolvedVersion!, options)
      : Promise.resolve(null),
  ]);
  const vulnerabilities = osvResult.vulns;
  let hasPartialCoverage = false;
  if (osvResult.truncated) {
    hasPartialCoverage = true;
    notTested.push({
      item: "Additional paginated OSV advisories (next_page_token)",
      reason:
        "api.osv.dev/v1/query returned next_page_token indicating truncated advisory coverage; review OSV directly.",
    });
  }

  // 4. Optional OpenSSF Scorecard via deps.dev project endpoint
  let scorecard: ScorecardSummary | null = null;
  if (!includeScorecard) {
    notTested.push({
      item: "OpenSSF Scorecard",
      reason: "Disabled by caller (include_scorecard: false).",
    });
  } else if (depsDevInfo?.sourceProjectId) {
    scorecard = await fetchDepsDevScorecard(depsDevInfo.sourceProjectId, options);
    if (!scorecard) {
      notTested.push({
        item: "OpenSSF Scorecard",
        reason: `deps.dev had no Scorecard record for project '${depsDevInfo.sourceProjectId}'.`,
      });
    }
  } else if (meta.registryStatus === "found") {
    notTested.push({
      item: "OpenSSF Scorecard",
      reason: depsDevInfo
        ? "No linked source repository returned by deps.dev for this release."
        : "Package version not indexed by api.deps.dev/v3.",
    });
  }

  // 5. License assessment (prefer registry SPDX/raw, enrich with deps.dev licenses fallback)
  const depsDevLicenseExpr =
    depsDevInfo && depsDevInfo.licenses.length > 0 ? depsDevInfo.licenses.join(" OR ") : null;
  const license = assessLicense(
    meta.rawLicense,
    denyLicenses,
    meta.spdxFallback ?? depsDevLicenseExpr,
  );

  if (meta.registryStatus === "found") {
    if (license.denied_by_policy) {
      findings.push({
        id: `LICENSE_DENIED:${ecosystem}:${name}`,
        severity: "error",
        locator,
        message: `License '${license.spdx ?? license.raw ?? "unknown"}' violates deny_licenses policy (${license.matched_denied.join(", ")}).`,
        remediation: "Replace the dependency with a permissively licensed alternative or obtain legal exception approval.",
      });
    } else if (license.copyleft_warning) {
      findings.push({
        id: `COPYLEFT_LICENSE:${ecosystem}:${name}`,
        severity: "warning",
        locator,
        message: `Package uses ${license.category} license '${license.spdx}'.`,
        remediation: "Review copyleft obligations before bundling into closed-source or SaaS software.",
      });
    } else if (license.category === "unknown") {
      findings.push({
        id: `LICENSE_UNKNOWN:${ecosystem}:${name}`,
        severity: "warning",
        locator,
        message: "Package does not declare a recognized SPDX license identifier.",
        remediation: "Inspect the upstream repository LICENSE file manually before adoption.",
      });
    }
  }

  // 6. Deprecated / yanked checks
  if (meta.yanked) {
    findings.push({
      id: `VERSION_YANKED:${ecosystem}:${name}@${resolvedVersion ?? "latest"}`,
      severity: "error",
      locator,
      message: meta.yankedReason ?? `Release '${resolvedVersion}' is yanked on ${ecosystem}.`,
      remediation: meta.latestStableVersion && meta.latestStableVersion !== resolvedVersion
        ? `Upgrade to non-yanked stable release '${meta.latestStableVersion}'.`
        : "Avoid installing yanked releases and select a maintained version.",
    });
  }

  if (meta.deprecated) {
    findings.push({
      id: `PACKAGE_DEPRECATED:${ecosystem}:${name}@${resolvedVersion ?? "latest"}`,
      severity: "warning",
      locator,
      message: meta.deprecationReason ?? `Package '${name}' is marked deprecated.`,
      remediation: "Migrate to the maintainer's recommended replacement package or newer major version.",
    });
  }

  // 7. Typosquatting alert
  if (typosquatting.suspicious) {
    const top = typosquatting.closest_matches[0]!;
    const isHighRiskTypo = top.distance <= 1 && meta.registryStatus === "package_not_found";
    findings.push({
      id: `TYPOSQUAT_SUSPECTED:${ecosystem}:${name}`,
      severity: isHighRiskTypo ? "error" : "warning",
      locator,
      message: `Package name '${name}' closely resembles popular ${ecosystem} package '${top.package}' (${top.reason}, distance=${top.distance}, similarity=${top.similarity}).`,
      remediation: `Confirm you intended '${name}' and not '${top.package}' before installing.`,
    });
  }

  // 8. OSV vulnerability findings
  for (const vuln of vulnerabilities) {
    const isError = severityMeetsThreshold(vuln.severity, failOnSeverity);
    const aliasText = vuln.aliases.length > 0 ? ` (${vuln.aliases.join(", ")})` : "";
    findings.push({
      id: `VULN:${vuln.id}:${ecosystem}:${name}`,
      severity: isError ? "error" : "warning",
      locator,
      message: `[${vuln.severity.toUpperCase()}] ${vuln.id}${aliasText}: ${vuln.summary}`,
      remediation:
        vuln.fixed_versions.length > 0
          ? `Upgrade '${name}' to fixed version ${vuln.fixed_versions[vuln.fixed_versions.length - 1]}.`
          : `Monitor advisory ${vuln.reference_url ?? vuln.id} for an upstream patch or substitute package.`,
    });
  }

  const vulnCounts = countVulnerabilities(vulnerabilities);
  if (vulnCounts.unknown > 0) {
    hasPartialCoverage = true;
    notTested.push({
      item: `${vulnCounts.unknown} unrated (unknown severity) OSV advisory(ies)`,
      reason:
        "Advisories without CVSS or ecosystem severity ratings cannot be assumed below fail_on_severity threshold; manual review required.",
    });
  }
  const publishedAt = meta.publishedAt ?? depsDevInfo?.publishedAt ?? null;
  const latestPublishedAt = meta.latestPublishedAt ?? publishedAt;
  const versionAgeDays = computeAgeDays(publishedAt, timestampUtc);
  const latestAgeDays = computeAgeDays(latestPublishedAt, timestampUtc);
  const isOutdated =
    resolvedVersion && meta.latestStableVersion
      ? resolvedVersion !== meta.latestStableVersion
      : null;

  const data: AuditPackageData = {
    ecosystem,
    name,
    requested_version: requestedVersion ?? null,
    resolved_version: resolvedVersion,
    latest_stable_version: meta.latestStableVersion,
    registry_status: meta.registryStatus,
    published_at: publishedAt,
    version_age_days: versionAgeDays,
    latest_published_at: latestPublishedAt,
    latest_age_days: latestAgeDays,
    is_outdated: isOutdated,
    deprecated: meta.deprecated,
    deprecation_reason: meta.deprecationReason,
    yanked: meta.yanked,
    yanked_reason: meta.yankedReason,
    license,
    vulnerabilities,
    vulnerability_counts: vulnCounts,
    typosquatting,
    scorecard,
  };

  const errorCount = findings.filter((f) => f.severity === "error").length;
  const warningCount = findings.filter((f) => f.severity === "warning").length;
  const summary =
    meta.registryStatus === "package_not_found"
      ? `Package ${ecosystem}:${name} was not found on registry (${errorCount} error(s), ${warningCount} warning(s)).`
      : errorCount > 0
        ? `Audit failed for ${locator}: ${vulnCounts.total} OSV advisory(ies) (${vulnCounts.critical} critical, ${vulnCounts.high} high), ${errorCount} error(s), ${warningCount} warning(s).`
        : hasPartialCoverage
          ? `Audit partial for ${locator}: ${vulnCounts.total} OSV advisory(ies) (${vulnCounts.unknown} unrated), license ${license.spdx ?? "unknown"}, ${warningCount} warning(s).`
          : `Audit passed for ${locator}: ${vulnCounts.total} OSV advisory(ies), license ${license.spdx ?? "unknown"}, ${warningCount} warning(s).`;

  return buildReceipt({
    tool: "audit_package",
    target: {
      ecosystem,
      name,
      version: requestedVersion ?? null,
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
