import { extractSpdxFromPypiClassifiers } from "./license.ts";
import { fetchAllowlistedJson } from "./upstream.ts";
import {
  OperationalFetchError,
  type Ecosystem,
  type ScorecardSummary,
  type ToolExecutionOptions,
} from "./types.ts";

export interface RegistryPackageMetadata {
  ecosystem: Ecosystem;
  name: string;
  registryStatus: "found" | "package_not_found" | "version_not_found";
  resolvedVersion: string | null;
  latestStableVersion: string | null;
  publishedAt: string | null;
  latestPublishedAt: string | null;
  rawLicense: string | null;
  spdxFallback: string | null;
  deprecated: boolean;
  deprecationReason: string | null;
  yanked: boolean;
  yankedReason: string | null;
}

export interface DepsDevVersionInfo {
  licenses: string[];
  publishedAt: string | null;
  sourceProjectId: string | null;
}

export function computeAgeDays(isoDate: string | null | undefined, referenceIso: string): number | null {
  if (!isoDate) return null;
  const publishedMs = Date.parse(isoDate);
  const refMs = Date.parse(referenceIso);
  if (!Number.isFinite(publishedMs) || !Number.isFinite(refMs)) return null;
  const deltaDays = Math.floor((refMs - publishedMs) / 86_400_000);
  return Math.max(0, deltaDays);
}

// --- npm ---

export const NPM_ABBREVIATED_ACCEPT = "application/vnd.npm.install-v1+json" as const;

interface NpmVersionEntry {
  name?: string;
  version?: string;
  license?: string | { type?: string };
  deprecated?: string | boolean;
}

interface NpmRegistryPayload {
  name?: string;
  "dist-tags"?: Record<string, string>;
  versions?: Record<string, NpmVersionEntry>;
  time?: Record<string, unknown>;
  license?: string | { type?: string };
}

function extractNpmLicense(
  entry: NpmVersionEntry | undefined,
  root?: { license?: string | { type?: string } },
): string | null {
  const candidate = entry?.license ?? root?.license;
  if (typeof candidate === "string") return candidate;
  if (candidate && typeof candidate === "object" && typeof candidate.type === "string") {
    return candidate.type;
  }
  return null;
}

function extractNpmDeprecation(entry: NpmVersionEntry | undefined): {
  deprecated: boolean;
  deprecationReason: string | null;
} {
  const deprecatedRaw = entry?.deprecated;
  const deprecated =
    (typeof deprecatedRaw === "string" && deprecatedRaw.trim().length > 0) ||
    deprecatedRaw === true;
  const deprecationReason =
    typeof deprecatedRaw === "string" && deprecatedRaw.trim().length > 0
      ? deprecatedRaw.trim()
      : deprecated
        ? "Version marked deprecated on npm"
        : null;
  return { deprecated, deprecationReason };
}

async function tryDepsDevVersionInfo(
  ecosystem: Ecosystem,
  name: string,
  version: string,
  options: ToolExecutionOptions,
): Promise<DepsDevVersionInfo | null> {
  try {
    return await fetchDepsDevVersionInfo(ecosystem, name, version, options);
  } catch (error) {
    if (error instanceof OperationalFetchError) {
      return null;
    }
    throw error;
  }
}

function isByteCapError(error: unknown): boolean {
  return error instanceof OperationalFetchError && /byte cap/i.test(error.message);
}

async function fetchNpmMetadata(
  name: string,
  requestedVersion: string | undefined,
  options: ToolExecutionOptions,
): Promise<RegistryPackageMetadata> {
  const encodedName = encodeURIComponent(name);

  // Fast path: when exact version is specified, fetch tiny single-version JSON directly
  if (requestedVersion) {
    const versionUrl = `https://registry.npmjs.org/${encodedName}/${encodeURIComponent(requestedVersion)}`;
    const latestUrl = `https://registry.npmjs.org/${encodedName}/latest`;

    const [verRes, latestRes] = await Promise.all([
      fetchAllowlistedJson<NpmVersionEntry>(versionUrl, {
        fetchImpl: options.fetchImpl,
        timeoutMs: options.timeoutMs,
        retryBaseDelayMs: options.retryBaseDelayMs,
        allowNotFound: true,
      }),
      fetchAllowlistedJson<NpmVersionEntry>(latestUrl, {
        fetchImpl: options.fetchImpl,
        timeoutMs: options.timeoutMs,
        retryBaseDelayMs: options.retryBaseDelayMs,
        allowNotFound: true,
      }),
    ]);

    if (!verRes.notFound && verRes.data) {
      const versionObj = verRes.data;
      const resolvedVersion = versionObj.version ?? requestedVersion;
      const latestVersion =
        !latestRes.notFound && typeof latestRes.data?.version === "string"
          ? latestRes.data.version
          : null;
      const { deprecated, deprecationReason } = extractNpmDeprecation(versionObj);
      let rawLicense = extractNpmLicense(versionObj, !latestRes.notFound ? latestRes.data ?? undefined : undefined);

      // Single-version npm endpoint omits `time`; fall back gracefully to api.deps.dev
      const depsVer = await tryDepsDevVersionInfo("npm", name, resolvedVersion, options);
      const publishedAt = depsVer?.publishedAt ?? null;
      if (!rawLicense && depsVer && depsVer.licenses.length > 0) {
        rawLicense = depsVer.licenses.join(" OR ");
      }

      let latestPublishedAt = latestVersion === resolvedVersion ? publishedAt : null;
      if (latestVersion && latestVersion !== resolvedVersion) {
        const depsLatest = await tryDepsDevVersionInfo("npm", name, latestVersion, options);
        latestPublishedAt = depsLatest?.publishedAt ?? null;
      }

      return {
        ecosystem: "npm",
        name,
        registryStatus: "found",
        resolvedVersion,
        latestStableVersion: latestVersion,
        publishedAt,
        latestPublishedAt: latestPublishedAt ?? publishedAt,
        rawLicense,
        spdxFallback: null,
        deprecated,
        deprecationReason,
        yanked: false,
        yankedReason: null,
      };
    }

    // Requested version returned 404; check if package exists via /latest
    if (!latestRes.notFound && latestRes.data) {
      const latestVersion =
        typeof latestRes.data.version === "string" ? latestRes.data.version : null;
      const depsLatest = latestVersion
        ? await tryDepsDevVersionInfo("npm", name, latestVersion, options)
        : null;
      let rawLicense = extractNpmLicense(latestRes.data);
      if (!rawLicense && depsLatest && depsLatest.licenses.length > 0) {
        rawLicense = depsLatest.licenses.join(" OR ");
      }
      return {
        ecosystem: "npm",
        name,
        registryStatus: "version_not_found",
        resolvedVersion: requestedVersion,
        latestStableVersion: latestVersion,
        publishedAt: null,
        latestPublishedAt: depsLatest?.publishedAt ?? null,
        rawLicense,
        spdxFallback: null,
        deprecated: false,
        deprecationReason: null,
        yanked: false,
        yankedReason: null,
      };
    }

    // Neither /{version} nor /latest returned 200; probe abbreviated packument to distinguish
    // nonexistent/unpublished package vs package without a `latest` dist-tag.
    try {
      const packRes = await fetchAllowlistedJson<NpmRegistryPayload>(
        `https://registry.npmjs.org/${encodedName}`,
        {
          headers: { Accept: NPM_ABBREVIATED_ACCEPT },
          fetchImpl: options.fetchImpl,
          timeoutMs: options.timeoutMs,
          retryBaseDelayMs: options.retryBaseDelayMs,
          allowNotFound: true,
        },
      );
      if (!packRes.notFound && packRes.data) {
        const timeMap = packRes.data.time ?? {};
        const isUnpublished = Boolean(
          timeMap["unpublished"] &&
            (!packRes.data.versions || Object.keys(packRes.data.versions).length === 0),
        );
        if (!isUnpublished) {
          const latestVersion = packRes.data["dist-tags"]?.["latest"] ?? null;
          return {
            ecosystem: "npm",
            name,
            registryStatus: "version_not_found",
            resolvedVersion: requestedVersion,
            latestStableVersion: latestVersion,
            publishedAt: null,
            latestPublishedAt:
              latestVersion && typeof timeMap[latestVersion] === "string"
                ? (timeMap[latestVersion] as string)
                : null,
            rawLicense: extractNpmLicense(
              latestVersion ? packRes.data.versions?.[latestVersion] : undefined,
              packRes.data,
            ),
            spdxFallback: null,
            deprecated: false,
            deprecationReason: null,
            yanked: false,
            yankedReason: null,
          };
        }
      }
    } catch (error) {
      if (isByteCapError(error)) {
        return {
          ecosystem: "npm",
          name,
          registryStatus: "version_not_found",
          resolvedVersion: requestedVersion,
          latestStableVersion: null,
          publishedAt: null,
          latestPublishedAt: null,
          rawLicense: null,
          spdxFallback: null,
          deprecated: false,
          deprecationReason: null,
          yanked: false,
          yankedReason: null,
        };
      }
      throw error;
    }

    return {
      ecosystem: "npm",
      name,
      registryStatus: "package_not_found",
      resolvedVersion: requestedVersion,
      latestStableVersion: null,
      publishedAt: null,
      latestPublishedAt: null,
      rawLicense: null,
      spdxFallback: null,
      deprecated: false,
      deprecationReason: null,
      yanked: false,
      yankedReason: null,
    };
  }

  // Latest / packument fetch: send abbreviated install-v1+json Accept header to avoid multi-MB full packuments.
  // If even the abbreviated packument exceeds the 4 MiB cap (e.g. typescript with thousands of nightlies),
  // fall back cleanly to the tiny /{pkg}/latest endpoint + api.deps.dev.
  const packumentUrl = `https://registry.npmjs.org/${encodedName}`;
  let res: Awaited<ReturnType<typeof fetchAllowlistedJson<NpmRegistryPayload>>>;
  try {
    res = await fetchAllowlistedJson<NpmRegistryPayload>(packumentUrl, {
      headers: { Accept: NPM_ABBREVIATED_ACCEPT },
      fetchImpl: options.fetchImpl,
      timeoutMs: options.timeoutMs,
      retryBaseDelayMs: options.retryBaseDelayMs,
      allowNotFound: true,
    });
  } catch (error) {
    if (!isByteCapError(error)) {
      throw error;
    }
    const latestRes = await fetchAllowlistedJson<NpmVersionEntry>(
      `https://registry.npmjs.org/${encodedName}/latest`,
      {
        fetchImpl: options.fetchImpl,
        timeoutMs: options.timeoutMs,
        retryBaseDelayMs: options.retryBaseDelayMs,
        allowNotFound: true,
      },
    );
    if (latestRes.notFound || !latestRes.data) {
      return {
        ecosystem: "npm",
        name,
        registryStatus: "package_not_found",
        resolvedVersion: null,
        latestStableVersion: null,
        publishedAt: null,
        latestPublishedAt: null,
        rawLicense: null,
        spdxFallback: null,
        deprecated: false,
        deprecationReason: null,
        yanked: false,
        yankedReason: null,
      };
    }
    const resolvedVersion = latestRes.data.version ?? null;
    const { deprecated, deprecationReason } = extractNpmDeprecation(latestRes.data);
    let rawLicense = extractNpmLicense(latestRes.data);
    const depsInfo = resolvedVersion
      ? await tryDepsDevVersionInfo("npm", name, resolvedVersion, options)
      : null;
    const publishedAt = depsInfo?.publishedAt ?? null;
    if (!rawLicense && depsInfo && depsInfo.licenses.length > 0) {
      rawLicense = depsInfo.licenses.join(" OR ");
    }
    return {
      ecosystem: "npm",
      name,
      registryStatus: "found",
      resolvedVersion,
      latestStableVersion: resolvedVersion,
      publishedAt,
      latestPublishedAt: publishedAt,
      rawLicense,
      spdxFallback: null,
      deprecated,
      deprecationReason,
      yanked: false,
      yankedReason: null,
    };
  }

  if (res.notFound || !res.data) {
    return {
      ecosystem: "npm",
      name,
      registryStatus: "package_not_found",
      resolvedVersion: null,
      latestStableVersion: null,
      publishedAt: null,
      latestPublishedAt: null,
      rawLicense: null,
      spdxFallback: null,
      deprecated: false,
      deprecationReason: null,
      yanked: false,
      yankedReason: null,
    };
  }

  const pkg = res.data;
  const timeMap = pkg.time ?? {};
  const isUnpublished = Boolean(timeMap["unpublished"] && (!pkg.versions || Object.keys(pkg.versions).length === 0));
  if (isUnpublished) {
    return {
      ecosystem: "npm",
      name,
      registryStatus: "package_not_found",
      resolvedVersion: null,
      latestStableVersion: null,
      publishedAt: null,
      latestPublishedAt: null,
      rawLicense: null,
      spdxFallback: null,
      deprecated: true,
      deprecationReason: "Package was unpublished from npm",
      yanked: true,
      yankedReason: "Package was unpublished from npm",
    };
  }

  const latestVersion = pkg["dist-tags"]?.["latest"] ?? null;
  const targetVersion = latestVersion;
  const versionsMap = pkg.versions ?? {};
  const versionObj = targetVersion ? versionsMap[targetVersion] : undefined;
  const { deprecated, deprecationReason } = extractNpmDeprecation(versionObj);

  let publishedAt =
    targetVersion && typeof timeMap[targetVersion] === "string"
      ? (timeMap[targetVersion] as string)
      : null;
  let latestPublishedAt =
    latestVersion && typeof timeMap[latestVersion] === "string"
      ? (timeMap[latestVersion] as string)
      : publishedAt;
  let rawLicense = extractNpmLicense(versionObj, pkg);

  // Abbreviated npm metadata omits `time` (and sometimes top-level license); enrich from api.deps.dev
  if (targetVersion && (publishedAt === null || rawLicense === null)) {
    const depsInfo = await tryDepsDevVersionInfo("npm", name, targetVersion, options);
    if (depsInfo) {
      if (publishedAt === null && depsInfo.publishedAt) {
        publishedAt = depsInfo.publishedAt;
        if (latestPublishedAt === null) {
          latestPublishedAt = depsInfo.publishedAt;
        }
      }
      if (rawLicense === null && depsInfo.licenses.length > 0) {
        rawLicense = depsInfo.licenses.join(" OR ");
      }
    }
  }

  return {
    ecosystem: "npm",
    name,
    registryStatus: "found",
    resolvedVersion: targetVersion,
    latestStableVersion: latestVersion,
    publishedAt,
    latestPublishedAt,
    rawLicense,
    spdxFallback: null,
    deprecated,
    deprecationReason,
    yanked: false,
    yankedReason: null,
  };
}

// --- PyPI ---

interface PypiFileEntry {
  upload_time_iso_8601?: string;
  yanked?: boolean;
  yanked_reason?: string | null;
}

interface PypiPayload {
  info?: {
    name?: string;
    version?: string;
    license?: string | null;
    license_expression?: string | null;
    classifiers?: string[];
    yanked?: boolean;
    yanked_reason?: string | null;
  };
  urls?: PypiFileEntry[];
  releases?: Record<string, PypiFileEntry[]>;
}

async function fetchPypiMetadata(
  name: string,
  requestedVersion: string | undefined,
  options: ToolExecutionOptions,
): Promise<RegistryPackageMetadata> {
  // Query version-specific endpoint when requestedVersion is given (keeps payload small < 100KB)
  const targetUrl = requestedVersion
    ? `https://pypi.org/pypi/${encodeURIComponent(name)}/${encodeURIComponent(requestedVersion)}/json`
    : `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;

  const res = await fetchAllowlistedJson<PypiPayload>(targetUrl, {
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs,
    retryBaseDelayMs: options.retryBaseDelayMs,
    allowNotFound: true,
  });

  if (res.notFound || !res.data?.info) {
    if (requestedVersion) {
      // Distinguish between missing package vs missing version
      const rootRes = await fetchAllowlistedJson<PypiPayload>(
        `https://pypi.org/pypi/${encodeURIComponent(name)}/json`,
        {
          fetchImpl: options.fetchImpl,
          timeoutMs: options.timeoutMs,
          retryBaseDelayMs: options.retryBaseDelayMs,
          allowNotFound: true,
        },
      );
      if (!rootRes.notFound && rootRes.data?.info) {
        const latestVer = rootRes.data.info.version ?? null;
        const latestFiles = rootRes.data.urls ?? [];
        const latestPublished = latestFiles[0]?.upload_time_iso_8601 ?? null;
        return {
          ecosystem: "pypi",
          name,
          registryStatus: "version_not_found",
          resolvedVersion: requestedVersion,
          latestStableVersion: latestVer,
          publishedAt: null,
          latestPublishedAt: latestPublished,
          rawLicense: rootRes.data.info.license_expression ?? rootRes.data.info.license ?? null,
          spdxFallback: extractSpdxFromPypiClassifiers(rootRes.data.info.classifiers),
          deprecated: false,
          deprecationReason: null,
          yanked: false,
          yankedReason: null,
        };
      }
    }

    return {
      ecosystem: "pypi",
      name,
      registryStatus: "package_not_found",
      resolvedVersion: requestedVersion ?? null,
      latestStableVersion: null,
      publishedAt: null,
      latestPublishedAt: null,
      rawLicense: null,
      spdxFallback: null,
      deprecated: false,
      deprecationReason: null,
      yanked: false,
      yankedReason: null,
    };
  }

  const info = res.data.info;
  const resolvedVersion = info.version ?? requestedVersion ?? null;
  const files = Array.isArray(res.data.urls) ? res.data.urls : [];
  const publishedAt = files.find((f) => typeof f.upload_time_iso_8601 === "string")?.upload_time_iso_8601 ?? null;

  const allFilesYanked = files.length > 0 && files.every((f) => f.yanked === true);
  const yanked = info.yanked === true || allFilesYanked;
  const yankedReason =
    info.yanked_reason?.trim() ||
    files.find((f) => typeof f.yanked_reason === "string" && f.yanked_reason.trim())?.yanked_reason?.trim() ||
    (yanked ? "Release yanked on PyPI" : null);

  const classifiers = Array.isArray(info.classifiers) ? info.classifiers : [];
  const inactiveClassifier = classifiers.some((c) => c.includes("Development Status :: 7 - Inactive"));
  const deprecated = inactiveClassifier;
  const deprecationReason = inactiveClassifier
    ? "Package declares 'Development Status :: 7 - Inactive' classifier on PyPI"
    : null;

  let latestStableVersion: string | null = resolvedVersion;
  let latestPublishedAt: string | null = publishedAt;

  if (requestedVersion) {
    // Look up latest version via compact deps.dev package endpoint first
    const depsPkg = await fetchDepsDevDefaultVersion("pypi", name, options);
    if (depsPkg.defaultVersion) {
      latestStableVersion = depsPkg.defaultVersion;
      latestPublishedAt = depsPkg.publishedAt ?? (depsPkg.defaultVersion === resolvedVersion ? publishedAt : null);
    }
  }

  const classifierSpdx = extractSpdxFromPypiClassifiers(classifiers);
  const rawLicense = info.license_expression?.trim() || info.license?.trim() || null;

  return {
    ecosystem: "pypi",
    name,
    registryStatus: "found",
    resolvedVersion,
    latestStableVersion,
    publishedAt,
    latestPublishedAt,
    rawLicense,
    spdxFallback: classifierSpdx,
    deprecated,
    deprecationReason,
    yanked,
    yankedReason,
  };
}

// --- Cargo (crates.io) ---

interface CrateVersionEntry {
  num?: string;
  yanked?: boolean;
  license?: string | null;
  created_at?: string;
  updated_at?: string;
}

interface CratesIoPayload {
  crate?: {
    id?: string;
    name?: string;
    max_stable_version?: string | null;
    max_version?: string | null;
    newest_version?: string | null;
    updated_at?: string;
    created_at?: string;
  };
  versions?: CrateVersionEntry[];
}

async function fetchCargoMetadata(
  name: string,
  requestedVersion: string | undefined,
  options: ToolExecutionOptions,
): Promise<RegistryPackageMetadata> {
  const url = `https://crates.io/api/v1/crates/${encodeURIComponent(name)}`;
  const res = await fetchAllowlistedJson<CratesIoPayload>(url, {
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs,
    retryBaseDelayMs: options.retryBaseDelayMs,
    allowNotFound: true,
  });

  if (res.notFound || !res.data?.crate) {
    return {
      ecosystem: "cargo",
      name,
      registryStatus: "package_not_found",
      resolvedVersion: requestedVersion ?? null,
      latestStableVersion: null,
      publishedAt: null,
      latestPublishedAt: null,
      rawLicense: null,
      spdxFallback: null,
      deprecated: false,
      deprecationReason: null,
      yanked: false,
      yankedReason: null,
    };
  }

  const crateInfo = res.data.crate;
  const versions = Array.isArray(res.data.versions) ? res.data.versions : [];
  const latestVersion =
    crateInfo.max_stable_version ??
    crateInfo.newest_version ??
    crateInfo.max_version ??
    versions.find((v) => !v.yanked)?.num ??
    versions[0]?.num ??
    null;

  const targetVersion = requestedVersion ?? latestVersion;
  const versionObj = targetVersion ? versions.find((v) => v.num === targetVersion) : undefined;
  const latestObj = latestVersion ? versions.find((v) => v.num === latestVersion) : undefined;

  if (requestedVersion && !versionObj) {
    return {
      ecosystem: "cargo",
      name,
      registryStatus: "version_not_found",
      resolvedVersion: requestedVersion,
      latestStableVersion: latestVersion,
      publishedAt: null,
      latestPublishedAt: latestObj?.created_at ?? crateInfo.updated_at ?? null,
      rawLicense: latestObj?.license ?? null,
      spdxFallback: null,
      deprecated: false,
      deprecationReason: null,
      yanked: false,
      yankedReason: null,
    };
  }

  const yanked = versionObj?.yanked === true;
  return {
    ecosystem: "cargo",
    name,
    registryStatus: "found",
    resolvedVersion: targetVersion,
    latestStableVersion: latestVersion,
    publishedAt: versionObj?.created_at ?? crateInfo.updated_at ?? null,
    latestPublishedAt: latestObj?.created_at ?? crateInfo.updated_at ?? null,
    rawLicense: versionObj?.license ?? latestObj?.license ?? null,
    spdxFallback: null,
    deprecated: false,
    deprecationReason: null,
    yanked,
    yankedReason: yanked ? `Crate version ${targetVersion} is yanked on crates.io` : null,
  };
}

export async function fetchRegistryMetadata(
  ecosystem: Ecosystem,
  name: string,
  requestedVersion?: string,
  options: ToolExecutionOptions = {},
): Promise<RegistryPackageMetadata> {
  switch (ecosystem) {
    case "npm":
      return fetchNpmMetadata(name, requestedVersion, options);
    case "pypi":
      return fetchPypiMetadata(name, requestedVersion, options);
    case "cargo":
      return fetchCargoMetadata(name, requestedVersion, options);
  }
}

// --- deps.dev v3 ---

interface DepsDevPackagePayload {
  versions?: Array<{
    versionKey?: { version?: string };
    isDefault?: boolean;
    publishedAt?: string;
  }>;
}

interface DepsDevVersionPayload {
  licenses?: string[];
  publishedAt?: string;
  relatedProjects?: Array<{
    projectKey?: { id?: string };
    relationType?: string;
  }>;
}

interface DepsDevProjectPayload {
  projectKey?: { id?: string };
  scorecard?: {
    date?: string;
    overallScore?: number;
  };
}

export async function fetchDepsDevDefaultVersion(
  ecosystem: Ecosystem,
  name: string,
  options: ToolExecutionOptions = {},
): Promise<{ defaultVersion: string | null; publishedAt: string | null }> {
  const url = `https://api.deps.dev/v3/systems/${ecosystem}/packages/${encodeURIComponent(name)}`;
  const res = await fetchAllowlistedJson<DepsDevPackagePayload>(url, {
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs,
    retryBaseDelayMs: options.retryBaseDelayMs,
    allowNotFound: true,
  });
  if (res.notFound || !Array.isArray(res.data?.versions)) {
    return { defaultVersion: null, publishedAt: null };
  }
  const def = res.data.versions.find((v) => v.isDefault) ?? res.data.versions[res.data.versions.length - 1];
  return {
    defaultVersion: def?.versionKey?.version ?? null,
    publishedAt: def?.publishedAt ?? null,
  };
}

export async function fetchDepsDevVersionInfo(
  ecosystem: Ecosystem,
  name: string,
  version: string,
  options: ToolExecutionOptions = {},
): Promise<DepsDevVersionInfo | null> {
  const url = `https://api.deps.dev/v3/systems/${ecosystem}/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}`;
  const res = await fetchAllowlistedJson<DepsDevVersionPayload>(url, {
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs,
    retryBaseDelayMs: options.retryBaseDelayMs,
    allowNotFound: true,
  });
  if (res.notFound || !res.data) {
    return null;
  }

  const licenses = Array.isArray(res.data.licenses)
    ? res.data.licenses.filter((l): l is string => typeof l === "string" && l.trim().length > 0)
    : [];
  const related = Array.isArray(res.data.relatedProjects) ? res.data.relatedProjects : [];
  const sourceRepo =
    related.find((p) => p.relationType === "SOURCE_REPO")?.projectKey?.id ??
    related.find((p) => typeof p.projectKey?.id === "string")?.projectKey?.id ??
    null;

  return {
    licenses,
    publishedAt: typeof res.data.publishedAt === "string" ? res.data.publishedAt : null,
    sourceProjectId: sourceRepo,
  };
}

export async function fetchDepsDevScorecard(
  projectId: string,
  options: ToolExecutionOptions = {},
): Promise<ScorecardSummary | null> {
  const url = `https://api.deps.dev/v3/projects/${encodeURIComponent(projectId)}`;
  const res = await fetchAllowlistedJson<DepsDevProjectPayload>(url, {
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs,
    retryBaseDelayMs: options.retryBaseDelayMs,
    allowNotFound: true,
  });
  if (res.notFound || !res.data?.scorecard) {
    return null;
  }
  const score = res.data.scorecard.overallScore;
  if (typeof score !== "number" || !Number.isFinite(score)) {
    return null;
  }
  return {
    project_id: res.data.projectKey?.id ?? projectId,
    overall_score: Number(score.toFixed(1)),
    date: typeof res.data.scorecard.date === "string" ? res.data.scorecard.date : null,
  };
}
