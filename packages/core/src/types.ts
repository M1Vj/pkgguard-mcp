export type Ecosystem = "npm" | "pypi" | "cargo";

export type ManifestType = "package.json" | "requirements.txt" | "Cargo.toml";

export type FindingSeverity = "error" | "warning" | "info";

export type VulnerabilitySeverity = "critical" | "high" | "medium" | "low" | "unknown";

export type FailOnSeverity = "critical" | "high" | "medium" | "low";

export type LicenseCategory =
  | "permissive"
  | "weak-copyleft"
  | "strong-copyleft"
  | "network-copyleft"
  | "proprietary"
  | "unknown";

export type PkgGuardStatus = "pass" | "fail" | "partial";

export type VersionPinStatus = "pinned" | "unpinned";

export type PkgGuardToolName =
  | "audit_package"
  | "audit_manifest_sbom"
  | "check_osv_vulnerabilities"
  | "compare_package_health";

export interface PkgGuardFinding {
  id: string;
  severity: FindingSeverity;
  locator: string;
  message: string;
  remediation: string;
}

export interface BaselineDiff {
  new: string[];
  open: string[];
  resolved: string[];
}

export interface NotTestedItem {
  item: string;
  reason: string;
}

export interface PkgGuardReceiptV1<TData = Record<string, unknown>> {
  schema_version: "pkgguard_receipt_v1";
  tool: PkgGuardToolName;
  timestamp_utc: string;
  target_hash: string;
  status: PkgGuardStatus;
  summary: string;
  data: TData;
  findings: PkgGuardFinding[];
  diff_vs_baseline: BaselineDiff | null;
  not_tested: NotTestedItem[];
  receipt_sha256: string;
}

export interface BaselineInput {
  baseline_finding_ids?: string[];
  baseline_receipt?: {
    findings?: Array<{ id: string }>;
  };
  timestamp_utc?: string;
}

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export interface ToolExecutionOptions {
  fetchImpl?: FetchLike;
  timeoutMs?: number;
  retryBaseDelayMs?: number;
}

export class PkgGuardError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "PkgGuardError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class InvalidInputError extends PkgGuardError {
  constructor(message: string, code = "INVALID_INPUT") {
    super(code, message, 400);
    this.name = "InvalidInputError";
  }
}

export class UpstreamBlockedError extends PkgGuardError {
  constructor(message: string, code = "UPSTREAM_BLOCKED") {
    super(code, message, 403);
    this.name = "UpstreamBlockedError";
  }
}

export class OperationalFetchError extends PkgGuardError {
  constructor(
    message: string,
    statusCode: 502 | 504 = 502,
    code: "OPERATIONAL_FETCH_ERROR" | "OPERATIONAL_FETCH_TIMEOUT" = statusCode === 504
      ? "OPERATIONAL_FETCH_TIMEOUT"
      : "OPERATIONAL_FETCH_ERROR",
  ) {
    super(code, message, statusCode);
    this.name = "OperationalFetchError";
  }
}

// Shared domain result structures

export interface VulnerabilityRecord {
  id: string;
  aliases: string[];
  severity: VulnerabilitySeverity;
  cvss_score: number | null;
  summary: string;
  fixed_versions: string[];
  reference_url: string | null;
}

export interface VulnerabilityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  total: number;
}

export interface LicenseAssessment {
  spdx: string | null;
  raw: string | null;
  category: LicenseCategory;
  copyleft_warning: boolean;
  denied_by_policy: boolean;
  matched_denied: string[];
}

export interface TyposquatMatch {
  package: string;
  distance: number;
  similarity: number;
  reason: string;
}

export interface TyposquatAssessment {
  suspicious: boolean;
  closest_matches: TyposquatMatch[];
}

export interface ScorecardSummary {
  project_id: string;
  overall_score: number;
  date: string | null;
}

// Tool inputs

export interface AuditPackageInput extends BaselineInput {
  ecosystem: Ecosystem;
  name: string;
  version?: string;
  deny_licenses?: string[];
  include_scorecard?: boolean;
  fail_on_severity?: FailOnSeverity;
}

export interface AuditManifestSbomInput extends BaselineInput {
  manifest_type: ManifestType;
  manifest_content: string;
  include_dev_dependencies?: boolean;
  deny_licenses?: string[];
  check_licenses?: boolean;
  fail_on_severity?: FailOnSeverity;
}

export interface OsvPackageTuple {
  ecosystem: Ecosystem;
  name: string;
  version: string;
}

export interface CheckOsvVulnerabilitiesInput extends BaselineInput {
  packages: OsvPackageTuple[];
  fail_on_severity?: FailOnSeverity;
}

export interface ComparePackageCandidate {
  ecosystem: Ecosystem;
  name: string;
  version?: string;
}

export interface ComparePackageHealthInput extends BaselineInput {
  packages: ComparePackageCandidate[];
  deny_licenses?: string[];
}

// Tool output data payloads

export interface AuditPackageData {
  ecosystem: Ecosystem;
  name: string;
  requested_version: string | null;
  resolved_version: string | null;
  latest_stable_version: string | null;
  registry_status: "found" | "package_not_found" | "version_not_found";
  published_at: string | null;
  version_age_days: number | null;
  latest_published_at: string | null;
  latest_age_days: number | null;
  is_outdated: boolean | null;
  deprecated: boolean;
  deprecation_reason: string | null;
  yanked: boolean;
  yanked_reason: string | null;
  license: LicenseAssessment;
  vulnerabilities: VulnerabilityRecord[];
  vulnerability_counts: VulnerabilityCounts;
  typosquatting: TyposquatAssessment;
  scorecard: ScorecardSummary | null;
}

export interface SbomDependencyAudit {
  ecosystem: Ecosystem;
  name: string;
  specifier: string;
  resolved_version: string | null;
  pin_status: VersionPinStatus;
  section: string;
  license: LicenseAssessment | null;
  vulnerabilities: VulnerabilityRecord[];
  vulnerability_counts: VulnerabilityCounts;
  recommended_upgrade_version: string | null;
  typosquatting: TyposquatAssessment;
}

export interface AuditManifestSbomData {
  manifest_type: ManifestType;
  ecosystem: Ecosystem;
  total_dependencies: number;
  audited_dependencies: number;
  unpinned_dependencies: number;
  skipped_dependencies: number;
  deny_licenses: string[];
  fail_on_severity: FailOnSeverity;
  vulnerability_counts: VulnerabilityCounts;
  license_summary: {
    permissive: number;
    weak_copyleft: number;
    strong_copyleft: number;
    network_copyleft: number;
    proprietary: number;
    unknown: number;
    denied: number;
  };
  dependencies: SbomDependencyAudit[];
}

export interface OsvPackageResult {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  vulnerabilities: VulnerabilityRecord[];
  vulnerability_counts: VulnerabilityCounts;
  recommended_upgrade_version: string | null;
}

export interface UpgradeRecommendation {
  ecosystem: Ecosystem;
  name: string;
  current_version: string;
  recommended_version: string;
  fixes_vuln_ids: string[];
  highest_severity: VulnerabilitySeverity;
}

export interface CheckOsvVulnerabilitiesData {
  total_packages: number;
  vulnerable_packages: number;
  fail_on_severity: FailOnSeverity;
  vulnerability_counts: VulnerabilityCounts;
  results: OsvPackageResult[];
  upgrade_recommendations: UpgradeRecommendation[];
}

export interface ComparedPackageEntry {
  rank: number;
  ecosystem: Ecosystem;
  name: string;
  resolved_version: string | null;
  latest_stable_version: string | null;
  registry_status: "found" | "package_not_found" | "version_not_found";
  health_score: number;
  score_breakdown: Record<string, number>;
  vulnerability_counts: VulnerabilityCounts;
  license: LicenseAssessment;
  latest_published_at: string | null;
  latest_age_days: number | null;
  deprecated: boolean;
  yanked: boolean;
  scorecard: ScorecardSummary | null;
  typosquatting_suspicious: boolean;
}

export interface ComparePackageHealthData {
  total_compared: number;
  recommended: {
    ecosystem: Ecosystem;
    name: string;
    health_score: number;
    reason: string;
  } | null;
  ranked_packages: ComparedPackageEntry[];
  comparison_table: Array<{
    rank: number;
    package: string;
    health_score: number;
    latest_version: string | null;
    latest_age_days: number | null;
    critical_high_vulns: number;
    total_vulns: number;
    license: string;
    copyleft_warning: boolean;
    deprecated_or_yanked: boolean;
    scorecard_score: number | null;
  }>;
}
