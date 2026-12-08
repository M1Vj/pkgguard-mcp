import { MAX_MANIFEST_CHARS } from "./manifests.ts";
import {
  InvalidInputError,
  type Ecosystem,
  type FailOnSeverity,
  type ManifestType,
  type PkgGuardToolName,
} from "./types.ts";

const VALID_ECOSYSTEMS: ReadonlySet<string> = new Set<Ecosystem>(["npm", "pypi", "cargo"]);
const VALID_MANIFEST_TYPES: ReadonlySet<string> = new Set<ManifestType>([
  "package.json",
  "requirements.txt",
  "Cargo.toml",
]);
const VALID_FAIL_ON_SEVERITIES: ReadonlySet<string> = new Set<FailOnSeverity>([
  "critical",
  "high",
  "medium",
  "low",
]);

const BASELINE_KEYS = ["baseline_finding_ids", "baseline_receipt", "timestamp_utc"] as const;

// Package name validation per ecosystem (strict, prevents URL/path traversal injection)
const NPM_NAME_RE = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i;
const PYPI_NAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
const CARGO_NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: readonly string[],
  context: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(obj)) {
    if (!allowedSet.has(key)) {
      throw new InvalidInputError(`${context} contains unsupported property '${key}'`);
    }
  }
}

function validateBaselineFields(obj: Record<string, unknown>): void {
  if (obj["baseline_finding_ids"] !== undefined) {
    if (
      !Array.isArray(obj["baseline_finding_ids"]) ||
      !obj["baseline_finding_ids"].every((id) => typeof id === "string")
    ) {
      throw new InvalidInputError("baseline_finding_ids must be an array of strings");
    }
  }

  if (obj["baseline_receipt"] !== undefined) {
    if (!isPlainObject(obj["baseline_receipt"])) {
      throw new InvalidInputError("baseline_receipt must be an object");
    }
    const findings = obj["baseline_receipt"]["findings"];
    if (findings !== undefined) {
      if (
        !Array.isArray(findings) ||
        !findings.every((item) => isPlainObject(item) && typeof item["id"] === "string")
      ) {
        throw new InvalidInputError("baseline_receipt.findings must be an array of objects with string id");
      }
    }
  }

  if (obj["timestamp_utc"] !== undefined) {
    if (
      typeof obj["timestamp_utc"] !== "string" ||
      obj["timestamp_utc"].trim().length === 0 ||
      !Number.isFinite(Date.parse(obj["timestamp_utc"]))
    ) {
      throw new InvalidInputError("timestamp_utc must be a valid ISO-8601 date-time string");
    }
  }
}

function validateEcosystem(value: unknown, fieldPath: string): Ecosystem {
  if (typeof value !== "string" || !VALID_ECOSYSTEMS.has(value)) {
    throw new InvalidInputError(
      `${fieldPath} must be one of 'npm', 'pypi', or 'cargo' (received '${String(value ?? "")}')`,
    );
  }
  return value as Ecosystem;
}

function validatePackageName(ecosystem: Ecosystem, value: unknown, fieldPath: string): void {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > 214) {
    throw new InvalidInputError(`${fieldPath} must be a non-empty package name string (<= 214 chars)`);
  }
  const trimmed = value.trim();
  if (trimmed.includes("..") || trimmed.includes("\\") || /\s/.test(trimmed)) {
    throw new InvalidInputError(`${fieldPath} contains illegal characters: '${trimmed}'`);
  }
  const ok =
    ecosystem === "npm"
      ? NPM_NAME_RE.test(trimmed)
      : ecosystem === "pypi"
        ? PYPI_NAME_RE.test(trimmed)
        : CARGO_NAME_RE.test(trimmed);
  if (!ok) {
    throw new InvalidInputError(
      `${fieldPath} is not a valid ${ecosystem} package name: '${trimmed}'`,
    );
  }
}

function validateVersion(value: unknown, fieldPath: string, required: boolean): void {
  if (value === undefined) {
    if (required) {
      throw new InvalidInputError(`${fieldPath} is required and must be a version string`);
    }
    return;
  }
  if (typeof value !== "string" || !VERSION_RE.test(value.trim())) {
    throw new InvalidInputError(`${fieldPath} must be a valid version string (received '${String(value ?? "")}')`);
  }
}

function validateDenyLicenses(value: unknown): void {
  if (value === undefined) return;
  if (
    !Array.isArray(value) ||
    value.length > 50 ||
    !value.every((entry) => typeof entry === "string" && entry.trim().length > 0)
  ) {
    throw new InvalidInputError("deny_licenses must be an array of up to 50 non-empty SPDX strings");
  }
}

function validateFailOnSeverity(value: unknown): void {
  if (value === undefined) return;
  if (typeof value !== "string" || !VALID_FAIL_ON_SEVERITIES.has(value)) {
    throw new InvalidInputError(
      "fail_on_severity must be one of 'critical', 'high', 'medium', or 'low'",
    );
  }
}

export function validateAuditPackageInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(
    args,
    [
      "ecosystem",
      "name",
      "version",
      "deny_licenses",
      "include_scorecard",
      "fail_on_severity",
      ...BASELINE_KEYS,
    ],
    "audit_package",
  );
  validateBaselineFields(args);
  const ecosystem = validateEcosystem(args["ecosystem"], "ecosystem");
  validatePackageName(ecosystem, args["name"], "name");
  validateVersion(args["version"], "version", false);
  validateDenyLicenses(args["deny_licenses"]);
  validateFailOnSeverity(args["fail_on_severity"]);

  if (args["include_scorecard"] !== undefined && typeof args["include_scorecard"] !== "boolean") {
    throw new InvalidInputError("include_scorecard must be a boolean");
  }
}

export function validateAuditManifestSbomInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(
    args,
    [
      "manifest_type",
      "manifest_content",
      "include_dev_dependencies",
      "deny_licenses",
      "check_licenses",
      "fail_on_severity",
      ...BASELINE_KEYS,
    ],
    "audit_manifest_sbom",
  );
  validateBaselineFields(args);

  if (typeof args["manifest_type"] !== "string" || !VALID_MANIFEST_TYPES.has(args["manifest_type"])) {
    throw new InvalidInputError(
      "manifest_type must be one of 'package.json', 'requirements.txt', or 'Cargo.toml'",
    );
  }
  if (
    typeof args["manifest_content"] !== "string" ||
    args["manifest_content"].trim().length === 0
  ) {
    throw new InvalidInputError("manifest_content must be a non-empty string");
  }
  if (args["manifest_content"].length > MAX_MANIFEST_CHARS) {
    throw new InvalidInputError(
      `manifest_content exceeds maximum allowed size of ${MAX_MANIFEST_CHARS} characters`,
    );
  }
  if (
    args["include_dev_dependencies"] !== undefined &&
    typeof args["include_dev_dependencies"] !== "boolean"
  ) {
    throw new InvalidInputError("include_dev_dependencies must be a boolean");
  }
  if (args["check_licenses"] !== undefined && typeof args["check_licenses"] !== "boolean") {
    throw new InvalidInputError("check_licenses must be a boolean");
  }
  validateDenyLicenses(args["deny_licenses"]);
  validateFailOnSeverity(args["fail_on_severity"]);
}

export function validateCheckOsvVulnerabilitiesInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(
    args,
    ["packages", "fail_on_severity", ...BASELINE_KEYS],
    "check_osv_vulnerabilities",
  );
  validateBaselineFields(args);
  validateFailOnSeverity(args["fail_on_severity"]);

  const packages = args["packages"];
  if (!Array.isArray(packages) || packages.length === 0) {
    throw new InvalidInputError("packages must be a non-empty array of { ecosystem, name, version } objects");
  }
  if (packages.length > 100) {
    throw new InvalidInputError(`packages exceeds hard cap of 100 entries (received ${packages.length})`);
  }

  for (let i = 0; i < packages.length; i++) {
    const pkg = packages[i];
    if (!isPlainObject(pkg)) {
      throw new InvalidInputError(`packages[${i}] must be an object`);
    }
    assertAllowedKeys(pkg, ["ecosystem", "name", "version"], `packages[${i}]`);
    const eco = validateEcosystem(pkg["ecosystem"], `packages[${i}].ecosystem`);
    validatePackageName(eco, pkg["name"], `packages[${i}].name`);
    validateVersion(pkg["version"], `packages[${i}].version`, true);
  }
}

export function validateComparePackageHealthInput(args: unknown): void {
  if (!isPlainObject(args)) {
    throw new InvalidInputError("Input must be a JSON object");
  }
  assertAllowedKeys(
    args,
    ["packages", "deny_licenses", ...BASELINE_KEYS],
    "compare_package_health",
  );
  validateBaselineFields(args);
  validateDenyLicenses(args["deny_licenses"]);

  const packages = args["packages"];
  if (!Array.isArray(packages) || packages.length < 2 || packages.length > 5) {
    throw new InvalidInputError(
      `packages must contain between 2 and 5 candidate packages (received ${Array.isArray(packages) ? packages.length : "non-array"})`,
    );
  }

  const seen = new Set<string>();
  for (let i = 0; i < packages.length; i++) {
    const pkg = packages[i];
    if (!isPlainObject(pkg)) {
      throw new InvalidInputError(`packages[${i}] must be an object`);
    }
    assertAllowedKeys(pkg, ["ecosystem", "name", "version"], `packages[${i}]`);
    const eco = validateEcosystem(pkg["ecosystem"], `packages[${i}].ecosystem`);
    validatePackageName(eco, pkg["name"], `packages[${i}].name`);
    validateVersion(pkg["version"], `packages[${i}].version`, false);

    const key = `${eco}:${(pkg["name"] as string).trim().toLowerCase()}:${typeof pkg["version"] === "string" ? pkg["version"].trim() : ""}`;
    if (seen.has(key)) {
      throw new InvalidInputError(`Duplicate candidate package at packages[${i}]: '${key}'`);
    }
    seen.add(key);
  }
}

export function validateToolInput(name: PkgGuardToolName, args: unknown): void {
  switch (name) {
    case "audit_package":
      validateAuditPackageInput(args);
      return;
    case "audit_manifest_sbom":
      validateAuditManifestSbomInput(args);
      return;
    case "check_osv_vulnerabilities":
      validateCheckOsvVulnerabilitiesInput(args);
      return;
    case "compare_package_health":
      validateComparePackageHealthInput(args);
      return;
    default: {
      const exhaustive: never = name;
      throw new InvalidInputError(`Unknown tool: ${String(exhaustive)}`);
    }
  }
}
