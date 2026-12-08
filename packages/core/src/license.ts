import type { LicenseAssessment, LicenseCategory } from "./types.ts";

const PERMISSIVE_IDS = new Set([
  "MIT",
  "MIT-0",
  "APACHE-2.0",
  "BSD-2-CLAUSE",
  "BSD-3-CLAUSE",
  "BSD-3-CLAUSE-CLEAR",
  "0BSD",
  "ISC",
  "UNLICENSE",
  "CC0-1.0",
  "ZLIB",
  "BSL-1.0",
  "PSF-2.0",
  "BLUEOAK-1.0.0",
  "WTFPL",
  "ARTISTIC-2.0",
  "POSTGRESQL",
  "NCSA",
  "MS-PL",
  "UNICODE-3.0",
  "UNICODE-DFS-2016",
]);

const WEAK_COPYLEFT_IDS = new Set([
  "LGPL-2.0",
  "LGPL-2.0-ONLY",
  "LGPL-2.0-OR-LATER",
  "LGPL-2.1",
  "LGPL-2.1-ONLY",
  "LGPL-2.1-OR-LATER",
  "LGPL-3.0",
  "LGPL-3.0-ONLY",
  "LGPL-3.0-OR-LATER",
  "MPL-1.1",
  "MPL-2.0",
  "EPL-1.0",
  "EPL-2.0",
  "CDDL-1.0",
  "CDDL-1.1",
  "CPL-1.0",
  "EUPL-1.2",
]);

const STRONG_COPYLEFT_IDS = new Set([
  "GPL-1.0",
  "GPL-1.0-ONLY",
  "GPL-1.0-OR-LATER",
  "GPL-2.0",
  "GPL-2.0-ONLY",
  "GPL-2.0-OR-LATER",
  "GPL-3.0",
  "GPL-3.0-ONLY",
  "GPL-3.0-OR-LATER",
  "CC-BY-SA-4.0",
  "OSL-3.0",
]);

const NETWORK_COPYLEFT_IDS = new Set([
  "AGPL-1.0",
  "AGPL-1.0-ONLY",
  "AGPL-1.0-OR-LATER",
  "AGPL-3.0",
  "AGPL-3.0-ONLY",
  "AGPL-3.0-OR-LATER",
  "SSPL-1.0",
  "BUSL-1.1",
]);

const PROPRIETARY_MARKERS = [
  "UNLICENSED",
  "PROPRIETARY",
  "COMMERCIAL",
  "SEE LICENSE IN",
  "ALL RIGHTS RESERVED",
  "NON-STANDARD",
];

const ALIAS_MAP: Record<string, string> = {
  "MIT LICENSE": "MIT",
  "THE MIT LICENSE": "MIT",
  "THE MIT LICENSE (MIT)": "MIT",
  "APACHE 2.0": "Apache-2.0",
  "APACHE 2": "Apache-2.0",
  "APACHE-2": "Apache-2.0",
  "APACHE LICENSE 2.0": "Apache-2.0",
  "APACHE LICENSE, VERSION 2.0": "Apache-2.0",
  "APACHE SOFTWARE LICENSE": "Apache-2.0",
  "BSD": "BSD-3-Clause",
  "BSD LICENSE": "BSD-3-Clause",
  "BSD 3-CLAUSE": "BSD-3-Clause",
  "BSD-3": "BSD-3-Clause",
  "BSD 2-CLAUSE": "BSD-2-Clause",
  "BSD-2": "BSD-2-Clause",
  "ISC LICENSE": "ISC",
  "ISC LICENSE (ISCL)": "ISC",
  "PYTHON SOFTWARE FOUNDATION LICENSE": "PSF-2.0",
  "MOZILLA PUBLIC LICENSE 2.0": "MPL-2.0",
  "MOZILLA PUBLIC LICENSE 2.0 (MPL 2.0)": "MPL-2.0",
  "GNU GENERAL PUBLIC LICENSE V3 (GPLV3)": "GPL-3.0-only",
  "GNU GENERAL PUBLIC LICENSE V3 OR LATER (GPLV3+)": "GPL-3.0-or-later",
  "GNU GENERAL PUBLIC LICENSE V2 (GPLV2)": "GPL-2.0-only",
  "GNU GENERAL PUBLIC LICENSE V2 OR LATER (GPLV2+)": "GPL-2.0-or-later",
  "GNU AFFERO GENERAL PUBLIC LICENSE V3": "AGPL-3.0-only",
  "GNU AFFERO GENERAL PUBLIC LICENSE V3 OR LATER (AGPLV3+)": "AGPL-3.0-or-later",
  "GNU LESSER GENERAL PUBLIC LICENSE V3 (LGPLV3)": "LGPL-3.0-only",
  "GNU LESSER GENERAL PUBLIC LICENSE V2.1 (LGPLV2.1)": "LGPL-2.1-only",
  "GPLV3": "GPL-3.0-only",
  "GPLV2": "GPL-2.0-only",
  "AGPLV3": "AGPL-3.0-only",
  "LGPLV3": "LGPL-3.0-only",
  "GPL3": "GPL-3.0-only",
  "AGPL3": "AGPL-3.0-only",
};

const CANONICAL_CASE: Record<string, string> = {
  "MIT": "MIT",
  "MIT-0": "MIT-0",
  "APACHE-2.0": "Apache-2.0",
  "BSD-2-CLAUSE": "BSD-2-Clause",
  "BSD-3-CLAUSE": "BSD-3-Clause",
  "0BSD": "0BSD",
  "ISC": "ISC",
  "UNLICENSE": "Unlicense",
  "CC0-1.0": "CC0-1.0",
  "ZLIB": "Zlib",
  "BSL-1.0": "BSL-1.0",
  "PSF-2.0": "PSF-2.0",
  "WTFPL": "WTFPL",
  "MPL-2.0": "MPL-2.0",
  "EPL-2.0": "EPL-2.0",
  "LGPL-2.1": "LGPL-2.1-only",
  "LGPL-2.1-ONLY": "LGPL-2.1-only",
  "LGPL-2.1-OR-LATER": "LGPL-2.1-or-later",
  "LGPL-3.0": "LGPL-3.0-only",
  "LGPL-3.0-ONLY": "LGPL-3.0-only",
  "LGPL-3.0-OR-LATER": "LGPL-3.0-or-later",
  "GPL-2.0": "GPL-2.0-only",
  "GPL-2.0-ONLY": "GPL-2.0-only",
  "GPL-2.0-OR-LATER": "GPL-2.0-or-later",
  "GPL-3.0": "GPL-3.0-only",
  "GPL-3.0-ONLY": "GPL-3.0-only",
  "GPL-3.0-OR-LATER": "GPL-3.0-or-later",
  "AGPL-3.0": "AGPL-3.0-only",
  "AGPL-3.0-ONLY": "AGPL-3.0-only",
  "AGPL-3.0-OR-LATER": "AGPL-3.0-or-later",
  "SSPL-1.0": "SSPL-1.0",
  "BUSL-1.1": "BUSL-1.1",
  "UNLICENSED": "UNLICENSED",
};

const CATEGORY_RISK_ORDER: Record<LicenseCategory, number> = {
  permissive: 0,
  "weak-copyleft": 1,
  unknown: 2,
  "strong-copyleft": 3,
  "network-copyleft": 4,
  proprietary: 5,
};

export function extractSpdxFromPypiClassifiers(classifiers: readonly string[] | undefined): string | null {
  if (!classifiers || classifiers.length === 0) return null;
  const found: string[] = [];
  for (const raw of classifiers) {
    if (!raw.startsWith("License ::")) continue;
    const parts = raw.split("::").map((p) => p.trim());
    const leaf = parts[parts.length - 1] ?? "";
    const upper = leaf.toUpperCase();
    if (upper in ALIAS_MAP) {
      found.push(ALIAS_MAP[upper]!);
    } else if (upper.includes("PROPRIETARY")) {
      found.push("PROPRIETARY");
    }
  }
  const unique = [...new Set(found)];
  if (unique.length === 0) return null;
  return unique.join(" OR ");
}

export type SpdxAstNode =
  | { kind: "license"; id: string; exception?: string }
  | { kind: "and"; left: SpdxAstNode; right: SpdxAstNode }
  | { kind: "or"; left: SpdxAstNode; right: SpdxAstNode };

type SpdxToken =
  | { type: "LPAREN" }
  | { type: "RPAREN" }
  | { type: "AND" }
  | { type: "OR" }
  | { type: "WITH" }
  | { type: "IDENT"; value: string };

function normalizeSingleToken(rawToken: string): string {
  const cleaned = rawToken.trim();
  const upper = cleaned.toUpperCase();
  if (upper in ALIAS_MAP) {
    return ALIAS_MAP[upper]!;
  }
  if (upper in CANONICAL_CASE) {
    return CANONICAL_CASE[upper]!;
  }
  return cleaned;
}

function preprocessSpdxRaw(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.toUpperCase() === "UNKNOWN" || trimmed.toUpperCase() === "NONE") {
    return null;
  }
  // Reject full multi-line license texts (> 120 chars) unless they start with a clear known header
  if (trimmed.length > 120 || trimmed.includes("\n")) {
    const firstLine = trimmed.split(/\r?\n/)[0]?.trim() ?? "";
    const upperFirst = firstLine.toUpperCase();
    if (upperFirst in ALIAS_MAP) return ALIAS_MAP[upperFirst]!;
    if (upperFirst.includes("MIT LICENSE")) return "MIT";
    if (upperFirst.includes("APACHE LICENSE") && trimmed.includes("2.0")) return "Apache-2.0";
    if (upperFirst.includes("GNU AFFERO GENERAL PUBLIC LICENSE")) return "AGPL-3.0-only";
    if (upperFirst.includes("GNU GENERAL PUBLIC LICENSE")) {
      return trimmed.includes("Version 3") ? "GPL-3.0-only" : "GPL-2.0-only";
    }
    return null;
  }

  // Whole-string alias match (preserves parenthesized aliases like "The MIT License (MIT)")
  const upperWhole = trimmed.toUpperCase();
  if (upperWhole in ALIAS_MAP) {
    return ALIAS_MAP[upperWhole]!;
  }

  // Handle Cargo's legacy slash syntax e.g. "MIT/Apache-2.0" -> "MIT OR Apache-2.0"
  const slashNormalized =
    !/\s+(?:OR|AND|WITH)\s+/i.test(trimmed) &&
    /^[A-Za-z0-9.+-]+(?:\s*\/\s*[A-Za-z0-9.+-]+)+$/.test(trimmed)
      ? trimmed.replace(/\s*\/\s*/g, " OR ")
      : trimmed;

  return slashNormalized;
}

function tokenizeSpdx(expr: string): SpdxToken[] {
  const tokens: SpdxToken[] = [];
  let segStart = 0;

  const flushSegment = (segment: string) => {
    const trimmed = segment.trim();
    if (!trimmed) return;
    const words = trimmed.split(/\s+/);
    let phrase: string[] = [];

    const flushPhrase = () => {
      if (phrase.length === 0) return;
      tokens.push({ type: "IDENT", value: normalizeSingleToken(phrase.join(" ")) });
      phrase = [];
    };

    for (const word of words) {
      const upper = word.toUpperCase();
      if (upper === "AND" || upper === "OR" || upper === "WITH") {
        flushPhrase();
        tokens.push({ type: upper });
      } else {
        phrase.push(word);
      }
    }
    flushPhrase();
  };

  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i]!;
    if (ch === "(" || ch === ")") {
      flushSegment(expr.slice(segStart, i));
      tokens.push({ type: ch === "(" ? "LPAREN" : "RPAREN" });
      segStart = i + 1;
    }
  }
  flushSegment(expr.slice(segStart));
  return tokens;
}

/**
 * Recursive-descent SPDX expression parser supporting parentheses, WITH, AND, and OR.
 * Operator precedence (highest to lowest): () > WITH > AND > OR.
 */
export function parseSpdxExpression(raw: string | null | undefined): SpdxAstNode | null {
  const preprocessed = preprocessSpdxRaw(raw);
  if (!preprocessed) return null;

  const tokens = tokenizeSpdx(preprocessed);
  if (tokens.length === 0) return null;

  let pos = 0;
  const peek = (): SpdxToken | undefined => tokens[pos];
  const consume = (): SpdxToken | undefined => tokens[pos++];

  const parseOr = (): SpdxAstNode | null => {
    let left = parseAnd();
    if (!left) return null;
    while (peek()?.type === "OR") {
      consume();
      const right = parseAnd();
      if (!right) return null;
      left = { kind: "or", left, right };
    }
    return left;
  };

  const parseAnd = (): SpdxAstNode | null => {
    let left = parsePrimary();
    if (!left) return null;
    while (peek()?.type === "AND") {
      consume();
      const right = parsePrimary();
      if (!right) return null;
      left = { kind: "and", left, right };
    }
    return left;
  };

  const parsePrimary = (): SpdxAstNode | null => {
    const tok = peek();
    if (!tok) return null;

    if (tok.type === "LPAREN") {
      consume();
      const inner = parseOr();
      if (!inner || peek()?.type !== "RPAREN") return null;
      consume();
      return inner;
    }

    if (tok.type === "IDENT") {
      consume();
      const id = tok.value;
      if (peek()?.type === "WITH") {
        consume();
        const excTok = peek();
        if (!excTok || excTok.type !== "IDENT") return null;
        consume();
        return { kind: "license", id, exception: excTok.value };
      }
      return { kind: "license", id };
    }

    return null;
  };

  const ast = parseOr();
  if (!ast || pos !== tokens.length) {
    return null;
  }
  return ast;
}

function formatSpdxAst(node: SpdxAstNode): string {
  switch (node.kind) {
    case "license":
      return node.exception ? `${node.id} WITH ${node.exception}` : node.id;
    case "and": {
      const left = node.left.kind === "or" ? `(${formatSpdxAst(node.left)})` : formatSpdxAst(node.left);
      const right = node.right.kind === "or" ? `(${formatSpdxAst(node.right)})` : formatSpdxAst(node.right);
      return `${left} AND ${right}`;
    }
    case "or": {
      const left = formatSpdxAst(node.left);
      const right = formatSpdxAst(node.right);
      return `${left} OR ${right}`;
    }
  }
}

export function normalizeSpdxExpression(raw: string | null | undefined): string | null {
  const ast = parseSpdxExpression(raw);
  if (!ast) return null;
  return formatSpdxAst(ast);
}

function classifySingleLicenseId(licenseId: string): LicenseCategory {
  const upper = licenseId.trim().toUpperCase();
  if (!upper || upper === "UNKNOWN") return "unknown";
  if (PERMISSIVE_IDS.has(upper)) return "permissive";
  if (NETWORK_COPYLEFT_IDS.has(upper) || upper.startsWith("AGPL")) return "network-copyleft";
  if (STRONG_COPYLEFT_IDS.has(upper) || upper.startsWith("GPL")) return "strong-copyleft";
  if (WEAK_COPYLEFT_IDS.has(upper) || upper.startsWith("LGPL") || upper.startsWith("MPL")) {
    return "weak-copyleft";
  }
  for (const marker of PROPRIETARY_MARKERS) {
    if (upper.includes(marker)) return "proprietary";
  }
  return "unknown";
}

function stripVersionVariant(id: string): string {
  return id.toUpperCase().replace(/-(ONLY|OR-LATER)$/, "").replace(/\+$/, "");
}

function licenseMatchesDenyPattern(licenseId: string, denyRule: string): boolean {
  const normId = licenseId.replace(/[()]/g, "").trim().toUpperCase();
  const normDeny = denyRule.replace(/[()]/g, "").trim().toUpperCase();
  if (!normId || !normDeny) return false;
  if (normId === normDeny) return true;
  // Allow "GPL-3.0" in deny_licenses to match "GPL-3.0-only" and "GPL-3.0-or-later"
  if (stripVersionVariant(normId) === stripVersionVariant(normDeny)) return true;
  // Allow family prefix like "AGPL" or "GPL" to match "AGPL-3.0-only" / "GPL-2.0-only"
  if (normId.startsWith(`${normDeny}-`)) return true;
  return false;
}

function evaluateAstCategory(node: SpdxAstNode): LicenseCategory {
  switch (node.kind) {
    case "license":
      return classifySingleLicenseId(node.id);
    case "and": {
      const leftCat = evaluateAstCategory(node.left);
      const rightCat = evaluateAstCategory(node.right);
      return CATEGORY_RISK_ORDER[leftCat] >= CATEGORY_RISK_ORDER[rightCat] ? leftCat : rightCat;
    }
    case "or": {
      const leftCat = evaluateAstCategory(node.left);
      const rightCat = evaluateAstCategory(node.right);
      return CATEGORY_RISK_ORDER[leftCat] <= CATEGORY_RISK_ORDER[rightCat] ? leftCat : rightCat;
    }
  }
}

function evaluateAstDeny(
  node: SpdxAstNode,
  denyLicenses: readonly string[],
): { denied: boolean; matched: Set<string> } {
  switch (node.kind) {
    case "license": {
      const fullLabel = node.exception ? `${node.id} WITH ${node.exception}` : node.id;
      for (const deny of denyLicenses) {
        if (
          licenseMatchesDenyPattern(node.id, deny) ||
          (node.exception !== undefined && licenseMatchesDenyPattern(fullLabel, deny))
        ) {
          return { denied: true, matched: new Set([fullLabel]) };
        }
      }
      return { denied: false, matched: new Set() };
    }
    case "and": {
      const left = evaluateAstDeny(node.left, denyLicenses);
      const right = evaluateAstDeny(node.right, denyLicenses);
      if (left.denied || right.denied) {
        const matched = new Set<string>();
        if (left.denied) {
          for (const item of left.matched) matched.add(item);
        }
        if (right.denied) {
          for (const item of right.matched) matched.add(item);
        }
        return { denied: true, matched };
      }
      return { denied: false, matched: new Set() };
    }
    case "or": {
      const left = evaluateAstDeny(node.left, denyLicenses);
      const right = evaluateAstDeny(node.right, denyLicenses);
      if (left.denied && right.denied) {
        const matched = new Set<string>([...left.matched, ...right.matched]);
        return { denied: true, matched };
      }
      return { denied: false, matched: new Set() };
    }
  }
}

/**
 * Evaluate a license expression AST against copyleft rules and deny_licenses policy.
 * Handles parentheses, WITH exceptions, OR (user may pick a compliant / least-restrictive branch),
 * and AND (must satisfy every operand).
 */
export function assessLicense(
  rawLicense: string | null | undefined,
  denyLicenses: readonly string[] = [],
  spdxFallback?: string | null,
): LicenseAssessment {
  const raw = rawLicense?.trim() || null;
  const ast = parseSpdxExpression(raw) ?? parseSpdxExpression(spdxFallback) ?? null;

  if (!ast) {
    return {
      spdx: null,
      raw,
      category: "unknown",
      copyleft_warning: false,
      denied_by_policy: false,
      matched_denied: [],
    };
  }

  const spdx = formatSpdxAst(ast);
  const bestCategory = evaluateAstCategory(ast);
  const copyleftWarning =
    bestCategory === "strong-copyleft" || bestCategory === "network-copyleft";

  const denyEval =
    denyLicenses.length > 0
      ? evaluateAstDeny(ast, denyLicenses)
      : { denied: false, matched: new Set<string>() };

  return {
    spdx,
    raw,
    category: bestCategory,
    copyleft_warning: copyleftWarning,
    denied_by_policy: denyEval.denied,
    matched_denied: denyEval.denied ? [...denyEval.matched].sort() : [],
  };
}
