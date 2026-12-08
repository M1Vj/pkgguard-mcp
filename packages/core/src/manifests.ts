import {
  InvalidInputError,
  type Ecosystem,
  type ManifestType,
  type VersionPinStatus,
} from "./types.ts";

export const MAX_SBOM_DEPENDENCIES = 100;
export const MAX_MANIFEST_CHARS = 512 * 1024; // 512 KiB

export interface ParsedDependency {
  ecosystem: Ecosystem;
  name: string;
  specifier: string;
  resolvedVersion: string | null;
  pinStatus: VersionPinStatus;
  isNonRegistry: boolean;
  section: string;
}

export interface SkippedDependency {
  item: string;
  reason: string;
}

export interface ParsedManifestResult {
  ecosystem: Ecosystem;
  dependencies: ParsedDependency[];
  skipped: SkippedDependency[];
}

/**
 * Redact credential-bearing URLs, pip index URLs, git+ URLs, and bearer/provider tokens
 * before any manifest fragment is persisted into receipts or error messages.
 */
export function redactSensitiveManifestText(raw: string): string {
  let out = raw;
  // Redact pip index/find-links URL targets completely (may contain private hosts or tokens)
  out = out.replace(
    /(--(?:extra-index-url|index-url|find-links)|(?:^|\s)-[if])(\s*=\s*|\s+)(\S+)/gi,
    "$1$2[REDACTED_URL]",
  );
  // Redact git+ URLs (e.g. git+https://user:token@github.com/org/repo.git)
  out = out.replace(/\bgit\+([a-z][a-z0-9+.-]*):\/\/\S+/gi, "git+$1://[REDACTED]");
  // Redact embedded credentials in any URL (scheme://user:pass@host or scheme://token@host)
  out = out.replace(/([a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi, "$1[REDACTED]@");
  // Redact sensitive query parameters
  out = out.replace(
    /([?&](?:access_token|auth|api_?key|key|token|password|passwd|secret|sig|signature)=)([^&\s'"]+)/gi,
    "$1[REDACTED]",
  );
  // Redact common raw token formats and Bearer headers
  out = out.replace(/\bBearer\s+\S+/gi, "Bearer [REDACTED]");
  out = out.replace(/\b(?:gh[pousr]_[A-Za-z0-9_]+|npm_[A-Za-z0-9_]+|pypi-[A-Za-z0-9_-]+|glpat-[A-Za-z0-9_-]+)\b/g, "[REDACTED]");
  return out;
}

const EXACT_SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function extractNpmVersion(specifier: string): {
  version: string | null;
  pinStatus: VersionPinStatus;
  isNonRegistry: boolean;
  skipReason?: string;
} {
  const trimmed = specifier.trim();
  const safeSpec = redactSensitiveManifestText(trimmed);

  if (!trimmed || trimmed === "*" || trimmed.toLowerCase() === "latest" || trimmed.toLowerCase() === "next") {
    return {
      version: null,
      pinStatus: "unpinned",
      isNonRegistry: false,
      skipReason: `Unpinned npm specifier '${safeSpec || "(empty)"}'; exact installed version requires a lockfile, OSV version check skipped`,
    };
  }
  if (/^(workspace:|file:|link:|portal:|git\+|github:|https?:|npm:)/i.test(trimmed)) {
    return {
      version: null,
      pinStatus: "unpinned",
      isNonRegistry: true,
      skipReason: `Non-registry or alias npm specifier '${safeSpec}'; OSV version check skipped`,
    };
  }

  // Only exact pinned semver ("18.0.0", "=18.0.0", "v18.0.0") is authoritative for OSV.
  const exactMatch = /^(?:=|v)?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/.exec(trimmed);
  if (exactMatch && exactMatch[1]) {
    return {
      version: exactMatch[1],
      pinStatus: "pinned",
      isNonRegistry: false,
    };
  }

  return {
    version: null,
    pinStatus: "unpinned",
    isNonRegistry: false,
    skipReason: `Unpinned npm version range '${safeSpec}'; exact installed version requires a lockfile, OSV version check skipped`,
  };
}

function parsePackageJson(
  content: string,
  includeDevDependencies: boolean,
): ParsedManifestResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch (error) {
    throw new InvalidInputError(
      `Invalid package.json JSON: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new InvalidInputError("package.json root must be a JSON object");
  }

  const root = parsed as Record<string, unknown>;
  const sections: Array<{ key: string; label: string }> = [
    { key: "dependencies", label: "dependencies" },
    { key: "optionalDependencies", label: "optionalDependencies" },
  ];
  if (includeDevDependencies) {
    sections.push({ key: "devDependencies", label: "devDependencies" });
  }

  const seen = new Set<string>();
  const dependencies: ParsedDependency[] = [];
  const skipped: SkippedDependency[] = [];

  for (const { key, label } of sections) {
    const sectionVal = root[key];
    if (sectionVal === undefined) continue;
    if (!sectionVal || typeof sectionVal !== "object" || Array.isArray(sectionVal)) {
      throw new InvalidInputError(`package.json '${key}' must be an object mapping package names to version strings`);
    }

    for (const [name, rawSpec] of Object.entries(sectionVal as Record<string, unknown>)) {
      if (typeof rawSpec !== "string") {
        throw new InvalidInputError(`package.json ${key}['${name}'] must be a string`);
      }
      const dedupeKey = name.toLowerCase();
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      const safeSpec = redactSensitiveManifestText(rawSpec.trim());
      const { version, pinStatus, isNonRegistry, skipReason } = extractNpmVersion(rawSpec);
      if (skipReason) {
        skipped.push({ item: `${name} (${label})`, reason: skipReason });
      }
      dependencies.push({
        ecosystem: "npm",
        name,
        specifier: safeSpec,
        resolvedVersion: version,
        pinStatus,
        isNonRegistry,
        section: label,
      });
    }
  }

  return { ecosystem: "npm", dependencies, skipped };
}

function parseRequirementsTxt(content: string): ParsedManifestResult {
  const dependencies: ParsedDependency[] = [];
  const skipped: SkippedDependency[] = [];
  const seen = new Set<string>();

  // Join line continuations ending with backslash
  const rawLines = content.replace(/\\\r?\n/g, " ").split(/\r?\n/);

  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    // Strip inline comments
    const withoutComment = rawLines[i]!.replace(/(?:^|\s)#.*$/, "").trim();
    if (!withoutComment) continue;

    const redactedLine = redactSensitiveManifestText(withoutComment);

    // Directives / flags (-r, -c, -e, --index-url, --extra-index-url, --hash, etc.)
    if (withoutComment.startsWith("-")) {
      skipped.push({
        item: `requirements.txt:L${lineNo}`,
        reason: `Skipped pip option/directive '${redactedLine.slice(0, 80)}'`,
      });
      continue;
    }

    // URL / VCS / local path requirements
    if (/^(?:https?:\/\/|git\+|hg\+|svn\+|bzr\+|\.\.?\/|\/)/i.test(withoutComment)) {
      skipped.push({
        item: `requirements.txt:L${lineNo}`,
        reason: `Skipped direct URL/VCS/local path requirement '${redactedLine.slice(0, 80)}'`,
      });
      continue;
    }

    // Strip environment markers ("; python_version < '3.11'") and trailing --hash options
    const cleanReq = withoutComment.split(";")[0]!.split("--")[0]!.trim();
    if (!cleanReq) continue;

    // Reject direct URL PEP 508 (`pkg @ https://...`)
    if (/\s@\s/.test(cleanReq)) {
      const redactedReq = redactSensitiveManifestText(cleanReq);
      skipped.push({
        item: `requirements.txt:L${lineNo}`,
        reason: `Skipped direct URL PEP 508 requirement '${redactedReq.slice(0, 80)}'`,
      });
      continue;
    }

    const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(.*)$/.exec(cleanReq);
    if (!match || !match[1]) {
      throw new InvalidInputError(
        `Malformed requirements.txt entry at line ${lineNo}: '${redactedLine}'`,
      );
    }

    const name = match[1];
    const spec = (match[2] ?? "").trim();
    const safeSpec = redactSensitiveManifestText(spec);
    const dedupeKey = name.toLowerCase().replace(/[-_.]+/g, "-");
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    let resolvedVersion: string | null = null;
    let pinStatus: VersionPinStatus = "unpinned";
    if (spec) {
      // Only exact single-clause == or === pins without wildcard '*' are authoritative for OSV
      const exactMatch = /^(?:===|==)\s*([A-Za-z0-9._+-]+)$/.exec(spec);
      if (exactMatch && exactMatch[1] && !exactMatch[1].includes("*")) {
        resolvedVersion = exactMatch[1];
        pinStatus = "pinned";
      } else {
        skipped.push({
          item: `${name} (requirements.txt:L${lineNo})`,
          reason: `Unpinned or range PyPI version specifier '${safeSpec}'; exact '==' pin required, OSV version check skipped`,
        });
      }
    } else {
      skipped.push({
        item: `${name} (requirements.txt:L${lineNo})`,
        reason: "No version pinned in requirements.txt; OSV version check skipped",
      });
    }

    dependencies.push({
      ecosystem: "pypi",
      name,
      specifier: safeSpec || "*",
      resolvedVersion,
      pinStatus,
      isNonRegistry: false,
      section: "requirements",
    });
  }

  return { ecosystem: "pypi", dependencies, skipped };
}

function extractCargoVersion(specifier: string): {
  version: string | null;
  pinStatus: VersionPinStatus;
  skipReason?: string;
} {
  const trimmed = specifier.trim();
  const safeSpec = redactSensitiveManifestText(trimmed);

  if (!trimmed || trimmed === "*") {
    return {
      version: null,
      pinStatus: "unpinned",
      skipReason: `Unpinned Cargo version specifier '${safeSpec || "(empty)"}'; OSV version check skipped`,
    };
  }

  // In Cargo.toml, bare "1.0.0" or "1.0" is a caret range (^1.0.0).
  // Only an explicit "=major.minor.patch" pin is an exact single version.
  const exactMatch = /^=\s*([^\s,]+)$/.exec(trimmed);
  if (exactMatch && exactMatch[1] && EXACT_SEMVER_RE.test(exactMatch[1])) {
    return {
      version: exactMatch[1],
      pinStatus: "pinned",
    };
  }

  return {
    version: null,
    pinStatus: "unpinned",
    skipReason: `Unpinned Cargo version range '${safeSpec}'; exact '=x.y.z' pin or Cargo.lock required, OSV version check skipped`,
  };
}

function stripTomlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== "\\") {
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble) {
      return line.slice(0, i);
    }
  }
  return line;
}

/**
 * Split a TOML table header into unquoted key segments, respecting single and double quotes.
 * Example: `target.'cfg(unix)'.dependencies` -> ["target", "cfg(unix)", "dependencies"]
 */
function parseTomlTableHeader(header: string): string[] {
  const segments: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < header.length; i++) {
    const ch = header[i]!;
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      continue;
    }
    if (inDouble) {
      if (ch === "\\" && i + 1 < header.length) {
        current += header[++i]!;
      } else if (ch === '"') {
        inDouble = false;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === ".") {
      segments.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  segments.push(current.trim());
  return segments.filter((seg) => seg.length > 0);
}

function parseCargoToml(
  content: string,
  includeDevDependencies: boolean,
): ParsedManifestResult {
  const allowedDepKinds = new Set<string>(["dependencies", "build-dependencies"]);
  if (includeDevDependencies) {
    allowedDepKinds.add("dev-dependencies");
  }

  const dependencies: ParsedDependency[] = [];
  const skipped: SkippedDependency[] = [];
  const seen = new Set<string>();

  let currentAllowedSection: string | null = null;
  let currentSubCrate: {
    section: string;
    key: string;
    pkgName?: string;
    version?: string;
    isLocalOrGit?: boolean;
  } | null = null;

  const flushSubCrate = () => {
    if (!currentSubCrate) return;
    const crateName = currentSubCrate.pkgName ?? currentSubCrate.key;
    const dedupeKey = crateName.toLowerCase().replace(/_/g, "-");
    if (!seen.has(dedupeKey)) {
      seen.add(dedupeKey);
      if (currentSubCrate.version) {
        const safeSpec = redactSensitiveManifestText(currentSubCrate.version.trim());
        const { version, pinStatus, skipReason } = extractCargoVersion(currentSubCrate.version);
        if (skipReason) {
          skipped.push({ item: `${crateName} (${currentSubCrate.section})`, reason: skipReason });
        }
        dependencies.push({
          ecosystem: "cargo",
          name: crateName,
          specifier: safeSpec,
          resolvedVersion: version,
          pinStatus,
          isNonRegistry: false,
          section: currentSubCrate.section,
        });
      } else {
        skipped.push({
          item: `${crateName} (${currentSubCrate.section})`,
          reason: currentSubCrate.isLocalOrGit
            ? "Path/git/workspace Cargo dependency without explicit registry version"
            : "Cargo dependency table has no version field",
        });
      }
    }
    currentSubCrate = null;
  };

  const lines = content.split(/\r?\n/);
  let sawAnyTomlStructure = false;

  for (let i = 0; i < lines.length; i++) {
    const clean = stripTomlComment(lines[i]!).trim();
    if (!clean) continue;

    // Section header (ignore [[array-of-tables]])
    const sectionMatch = /^\[([^\[\]]+)\]$/.exec(clean);
    if (sectionMatch && sectionMatch[1]) {
      flushSubCrate();
      sawAnyTomlStructure = true;
      const header = sectionMatch[1].trim();
      const parts = parseTomlTableHeader(header);

      currentAllowedSection = null;

      if (parts.length === 1 && allowedDepKinds.has(parts[0]!)) {
        // [dependencies], [dev-dependencies], [build-dependencies]
        currentAllowedSection = parts[0]!;
      } else if (parts.length === 2 && parts[0] === "workspace" && parts[1] === "dependencies") {
        // [workspace.dependencies]
        currentAllowedSection = "workspace.dependencies";
      } else if (parts.length === 3 && parts[0] === "target" && allowedDepKinds.has(parts[2]!)) {
        // [target.'cfg(unix)'.dependencies], [target.'cfg(windows)'.dev-dependencies], etc.
        currentAllowedSection = header;
      } else if (parts.length === 2 && allowedDepKinds.has(parts[0]!)) {
        // [dependencies.serde], [dev-dependencies.tokio]
        currentSubCrate = { section: parts[0]!, key: parts[1]! };
      } else if (
        parts.length === 3 &&
        parts[0] === "workspace" &&
        parts[1] === "dependencies"
      ) {
        // [workspace.dependencies.serde]
        currentSubCrate = { section: "workspace.dependencies", key: parts[2]! };
      } else if (parts.length === 4 && parts[0] === "target" && allowedDepKinds.has(parts[2]!)) {
        // [target.'cfg(unix)'.dependencies.libc]
        currentSubCrate = {
          section: `target.${parts[1]!}.${parts[2]!}`,
          key: parts[3]!,
        };
      }
      continue;
    }

    if (clean.includes("=")) {
      sawAnyTomlStructure = true;
    }

    // Inside a sub-table like [dependencies.serde] or [target.'cfg(unix)'.dependencies.libc]
    if (currentSubCrate) {
      const kv = /^([A-Za-z0-9_-]+)\s*=\s*(.+)$/.exec(clean);
      if (kv && kv[1] && kv[2]) {
        const k = kv[1];
        const v = kv[2].trim();
        const strVal = /^["']([^"']+)["']$/.exec(v)?.[1];
        if (k === "version" && strVal) {
          currentSubCrate.version = strVal;
        } else if (k === "package" && strVal) {
          currentSubCrate.pkgName = strVal;
        } else if (k === "path" || k === "git" || k === "workspace") {
          currentSubCrate.isLocalOrGit = true;
        }
      }
      continue;
    }

    if (!currentAllowedSection) continue;

    // Match key = value inside allowed dependency section
    const eqIdx = clean.indexOf("=");
    if (eqIdx === -1) continue;
    const rawKey = clean.slice(0, eqIdx).trim().replace(/^["']|["']$/g, "");
    const rawVal = clean.slice(eqIdx + 1).trim();
    if (!rawKey) continue;

    // Simple string version: serde = "=1.0.215" or serde = "1.0"
    const simpleStr = /^["']([^"']+)["']$/.exec(rawVal);
    if (simpleStr && simpleStr[1] !== undefined) {
      const dedupeKey = rawKey.toLowerCase().replace(/_/g, "-");
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      const safeSpec = redactSensitiveManifestText(simpleStr[1].trim());
      const { version, pinStatus, skipReason } = extractCargoVersion(simpleStr[1]);
      if (skipReason) {
        skipped.push({ item: `${rawKey} (${currentAllowedSection})`, reason: skipReason });
      }
      dependencies.push({
        ecosystem: "cargo",
        name: rawKey,
        specifier: safeSpec,
        resolvedVersion: version,
        pinStatus,
        isNonRegistry: false,
        section: currentAllowedSection,
      });
      continue;
    }

    // Inline table: tokio = { version = "=1.40.0", features = ["full"] }
    if (rawVal.startsWith("{")) {
      const versionMatch = /\bversion\s*=\s*["']([^"']+)["']/.exec(rawVal);
      const packageMatch = /\bpackage\s*=\s*["']([^"']+)["']/.exec(rawVal);
      const isLocalOrGit = /\b(?:path|git|workspace)\s*=/.test(rawVal);
      const crateName = packageMatch?.[1] ?? rawKey;
      const dedupeKey = crateName.toLowerCase().replace(/_/g, "-");
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      if (versionMatch && versionMatch[1]) {
        const safeSpec = redactSensitiveManifestText(versionMatch[1].trim());
        const { version, pinStatus, skipReason } = extractCargoVersion(versionMatch[1]);
        if (skipReason) {
          skipped.push({ item: `${crateName} (${currentAllowedSection})`, reason: skipReason });
        }
        dependencies.push({
          ecosystem: "cargo",
          name: crateName,
          specifier: safeSpec,
          resolvedVersion: version,
          pinStatus,
          isNonRegistry: false,
          section: currentAllowedSection,
        });
      } else {
        skipped.push({
          item: `${crateName} (${currentAllowedSection})`,
          reason: isLocalOrGit
            ? "Path/git/workspace Cargo dependency without explicit registry version"
            : "Inline Cargo dependency table omits version",
        });
      }
    }
  }

  flushSubCrate();

  if (!sawAnyTomlStructure && content.trim().length > 0) {
    throw new InvalidInputError("Cargo.toml does not appear to contain valid TOML tables or assignments");
  }

  return { ecosystem: "cargo", dependencies, skipped };
}

export function parseManifest(
  manifestType: ManifestType,
  manifestContent: string,
  includeDevDependencies = true,
): ParsedManifestResult {
  if (manifestContent.length > MAX_MANIFEST_CHARS) {
    throw new InvalidInputError(
      `manifest_content exceeds maximum allowed size of ${MAX_MANIFEST_CHARS} characters`,
    );
  }

  let result: ParsedManifestResult;
  switch (manifestType) {
    case "package.json":
      result = parsePackageJson(manifestContent, includeDevDependencies);
      break;
    case "requirements.txt":
      result = parseRequirementsTxt(manifestContent);
      break;
    case "Cargo.toml":
      result = parseCargoToml(manifestContent, includeDevDependencies);
      break;
  }

  if (result.dependencies.length > MAX_SBOM_DEPENDENCIES) {
    throw new InvalidInputError(
      `Manifest contains ${result.dependencies.length} dependencies, exceeding the hard cap of ${MAX_SBOM_DEPENDENCIES}`,
    );
  }

  return result;
}
