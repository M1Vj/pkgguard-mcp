import { POPULAR_PACKAGES_BY_ECOSYSTEM } from "./data/popularPackages.ts";
import type { Ecosystem, TyposquatAssessment, TyposquatMatch } from "./types.ts";

/**
 * Normalize package names according to ecosystem canonical equivalence rules:
 * - PyPI (PEP 503): case-insensitive, runs of [-_.] collapse to "-"
 * - Cargo: case-insensitive, "-" and "_" are equivalent
 * - npm: case-insensitive
 */
export function canonicalizePackageName(ecosystem: Ecosystem, name: string): string {
  const lower = name.trim().toLowerCase();
  if (ecosystem === "pypi") {
    return lower.replace(/[-_.]+/g, "-");
  }
  if (ecosystem === "cargo") {
    return lower.replace(/_/g, "-");
  }
  return lower;
}

function stripSeparators(value: string): string {
  return value.replace(/[-_.@/]/g, "");
}

function normalizeHomoglyphs(value: string): string {
  return value
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/vv/g, "w")
    .replace(/rn/g, "m");
}

/**
 * Optimal String Alignment / Damerau-Levenshtein distance (treats adjacent transpositions as cost 1).
 */
export function damerauLevenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i]![0] = i;
  for (let j = 0; j <= n; j++) dp[0]![j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(
        dp[i - 1]![j]! + 1, // deletion
        dp[i]![j - 1]! + 1, // insertion
        dp[i - 1]![j - 1]! + cost, // substitution
      );
      if (
        i > 1 &&
        j > 1 &&
        a[i - 1] === b[j - 2] &&
        a[i - 2] === b[j - 1]
      ) {
        val = Math.min(val, dp[i - 2]![j - 2]! + 1); // transposition
      }
      dp[i]![j] = val;
    }
  }
  return dp[m]![n]!;
}

const COMBO_AFFX_BY_ECOSYSTEM: Record<Ecosystem, { prefixes: readonly string[]; suffixes: readonly string[] }> = {
  npm: {
    prefixes: ["node-", "js-", "npm-", "my-", "real-", "official-"],
    suffixes: ["-js", "-node", "-npm", "-cli", "-utils", "-lib", "-sdk", "js", "2"],
  },
  pypi: {
    prefixes: ["py-", "python-", "pypi-", "my-", "official-"],
    suffixes: ["-py", "-python", "-lib", "-sdk", "-cli", "-utils", "py", "2", "3"],
  },
  cargo: {
    prefixes: ["rs-", "rust-", "cargo-", "my-", "official-"],
    suffixes: ["-rs", "-rust", "-crate", "-lib", "-cli", "-utils", "rs", "2"],
  },
};

const LEGITIMATE_FORMAT_VERSION_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ["json", "5"],
  ["http", "2"],
  ["http", "3"],
  ["oauth", "2"],
  ["html", "5"],
  ["css", "3"],
  ["mysql", "2"],
  ["sqlite", "3"],
  ["ssh", "2"],
  ["bzip", "2"],
  ["flate", "2"],
  ["xml", "2"],
  ["sha", "2"],
  ["sha", "3"],
];

const KNOWN_LEGITIMATE_PACKAGES: Record<Ecosystem, ReadonlySet<string>> = {
  npm: new Set([
    "http2",
    "oauth2",
    "json5",
    "html5",
    "lodash-es",
    "react-is",
  ]),
  pypi: new Set([
    "http2",
    "oauth2",
    "json5",
    "html5",
    "psycopg3",
    "pypdf3",
  ]),
  cargo: new Set([
    "serde-json5",
    "serde-with",
    "serde-bytes",
    "serde-repr",
    "http2",
    "oauth2",
    "json5",
    "rand-core",
    "rand-chacha",
    "tokio-util",
    "tokio-stream",
    "futures-lite",
    "regex-lite",
    "regex-syntax",
    "sha3",
    "md5",
  ]),
};

function isLegitimateNumericFormatSuffix(candidate: string, popular: string): boolean {
  for (const [stem, digit] of LEGITIMATE_FORMAT_VERSION_PAIRS) {
    if (popular.endsWith(stem) && candidate === `${popular}${digit}`) {
      return true;
    }
  }
  return false;
}

function collectCandidateMatches(
  ecosystem: Ecosystem,
  candidateCanon: string,
  popularCanonMap: ReadonlyMap<string, string>,
  reasonPrefix: string,
): TyposquatMatch[] {
  if (candidateCanon.length < 4) return [];
  if (popularCanonMap.has(candidateCanon)) return [];
  if (KNOWN_LEGITIMATE_PACKAGES[ecosystem].has(candidateCanon)) return [];

  const strippedInput = stripSeparators(candidateCanon);
  const homoglyphInput = normalizeHomoglyphs(candidateCanon);
  const affixes = COMBO_AFFX_BY_ECOSYSTEM[ecosystem];
  const matches: TyposquatMatch[] = [];

  for (const [popularCanon, originalPopular] of popularCanonMap.entries()) {
    if (popularCanon.length < 3) continue;
    if (isLegitimateNumericFormatSuffix(candidateCanon, popularCanon)) continue;

    // 1. Separator-stripped exact collision (e.g. "lod-ash" vs "lodash" or "serdejson" vs "serde_json")
    if (strippedInput.length >= 4 && strippedInput === stripSeparators(popularCanon)) {
      matches.push({
        package: originalPopular,
        distance: 1,
        similarity: 0.95,
        reason: `${reasonPrefix}separator_confusion`,
      });
      continue;
    }

    // 2. Homoglyph / leetspeak collision (e.g. "expr3ss" vs "express", "r3quests" vs "requests")
    if (
      homoglyphInput === normalizeHomoglyphs(popularCanon) &&
      candidateCanon !== popularCanon
    ) {
      matches.push({
        package: originalPopular,
        distance: 1,
        similarity: 0.94,
        reason: `${reasonPrefix}homoglyph_substitution`,
      });
      continue;
    }

    // 3. Combosquatting prefix/suffix around popular name (e.g. "requests-py", "node-express")
    if (popularCanon.length >= 4) {
      let comboMatched = false;
      for (const pfx of affixes.prefixes) {
        if (candidateCanon === `${pfx}${popularCanon}`) {
          comboMatched = true;
          break;
        }
      }
      if (!comboMatched) {
        for (const sfx of affixes.suffixes) {
          if (candidateCanon === `${popularCanon}${sfx}`) {
            comboMatched = true;
            break;
          }
        }
      }
      if (comboMatched) {
        const maxLen = Math.max(candidateCanon.length, popularCanon.length);
        const dist = damerauLevenshtein(candidateCanon, popularCanon);
        matches.push({
          package: originalPopular,
          distance: dist,
          similarity: Number((1 - dist / maxLen).toFixed(3)),
          reason: `${reasonPrefix}combosquatting_affix`,
        });
        continue;
      }
    }

    // 4. Damerau-Levenshtein edit distance check
    if (Math.abs(candidateCanon.length - popularCanon.length) > 2) continue;
    const dist = damerauLevenshtein(candidateCanon, popularCanon);
    const maxLen = Math.max(candidateCanon.length, popularCanon.length);
    const similarity = Number((1 - dist / maxLen).toFixed(3));

    if (dist === 1 && popularCanon.length >= 4) {
      matches.push({
        package: originalPopular,
        distance: dist,
        similarity,
        reason: `${reasonPrefix}edit_distance_1`,
      });
    } else if (dist === 2 && popularCanon.length >= 7 && similarity >= 0.78) {
      matches.push({
        package: originalPopular,
        distance: dist,
        similarity,
        reason: `${reasonPrefix}edit_distance_2_high_similarity`,
      });
    }
  }

  return matches;
}

export function detectTyposquatting(ecosystem: Ecosystem, rawName: string): TyposquatAssessment {
  const popular = POPULAR_PACKAGES_BY_ECOSYSTEM[ecosystem];
  const canonicalInput = canonicalizePackageName(ecosystem, rawName);

  const popularCanonMap = new Map<string, string>();
  for (const pkg of popular) {
    popularCanonMap.set(canonicalizePackageName(ecosystem, pkg), pkg);
  }

  // Exact canonical match against top-200 or known legitimate package -> safe
  if (
    popularCanonMap.has(canonicalInput) ||
    KNOWN_LEGITIMATE_PACKAGES[ecosystem].has(canonicalInput)
  ) {
    return { suspicious: false, closest_matches: [] };
  }

  const matches = collectCandidateMatches(ecosystem, canonicalInput, popularCanonMap, "");

  // For scoped npm packages (@scope/tail), also inspect the unscoped tail against top-200
  if (ecosystem === "npm" && canonicalInput.startsWith("@") && canonicalInput.includes("/")) {
    const slashIdx = canonicalInput.indexOf("/");
    const tail = canonicalInput.slice(slashIdx + 1);
    if (tail && !popularCanonMap.has(tail) && !KNOWN_LEGITIMATE_PACKAGES.npm.has(tail)) {
      const tailMatches = collectCandidateMatches(
        ecosystem,
        tail,
        popularCanonMap,
        "scoped_tail_",
      );
      const seenPackages = new Set(matches.map((m) => m.package));
      for (const tm of tailMatches) {
        if (!seenPackages.has(tm.package)) {
          matches.push(tm);
          seenPackages.add(tm.package);
        }
      }
    }
  }

  matches.sort((a, b) => {
    if (a.distance !== b.distance) return a.distance - b.distance;
    if (a.similarity !== b.similarity) return b.similarity - a.similarity;
    return a.package < b.package ? -1 : a.package > b.package ? 1 : 0;
  });

  const topMatches = matches.slice(0, 5);
  return {
    suspicious: topMatches.length > 0,
    closest_matches: topMatches,
  };
}
