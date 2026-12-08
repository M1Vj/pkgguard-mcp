import { describe, expect, test } from "bun:test";
import {
  ALLOWED_UPSTREAM_HOSTS,
  MAX_UPSTREAM_RESPONSE_BYTES,
  OperationalFetchError,
  PKGGUARD_USER_AGENT,
  POPULAR_PACKAGES_BY_ECOSYSTEM,
  UpstreamBlockedError,
  assertAllowedUpstreamUrl,
  assessLicense,
  calculateCvssV3BaseScore,
  detectTyposquatting,
  fetchAllowlistedJson,
} from "../packages/core/src/index.ts";

describe("Strict Upstream Allowlist, Retries, Bounds, Top-200 Typosquatting & License Policy", () => {
  test("enforces exact 5-host HTTPS allowlist and blocks non-allowlisted URLs, ports, credentials, HTTP, and off-allowlist redirects", async () => {
    expect([...ALLOWED_UPSTREAM_HOSTS].sort()).toEqual([
      "api.deps.dev",
      "api.osv.dev",
      "crates.io",
      "pypi.org",
      "registry.npmjs.org",
    ]);

    for (const allowed of [
      "https://api.osv.dev/v1/query",
      "https://api.deps.dev/v3/systems/npm/packages/zod",
      "https://registry.npmjs.org/zod",
      "https://pypi.org/pypi/requests/json",
      "https://crates.io/api/v1/crates/serde",
    ]) {
      expect(assertAllowedUpstreamUrl(allowed).protocol).toBe("https:");
    }

    const blocked = [
      "http://api.osv.dev/v1/query",
      "https://evil.example/v1/query",
      "https://169.254.169.254/latest/meta-data/",
      "https://127.0.0.1/admin",
      "https://api.osv.dev:8443/v1/query",
      "https://user:pass@api.osv.dev/v1/query",
      "https://api.osv.dev.evil.example/v1/query",
      "file:///etc/passwd",
    ];
    for (const url of blocked) {
      expect(() => assertAllowedUpstreamUrl(url)).toThrow(UpstreamBlockedError);
    }

    // Off-allowlist redirect must fail closed with UpstreamBlockedError (403)
    await expect(
      fetchAllowlistedJson("https://crates.io/api/v1/crates/serde", {
        fetchImpl: async () =>
          new Response(null, {
            status: 302,
            headers: { Location: "http://169.254.169.254/latest/meta-data/" },
          }),
      }),
    ).rejects.toThrow(UpstreamBlockedError);
  });

  test("sends polite User-Agent, retries 429/503 politely, and enforces 4 MiB response cap and timeout", async () => {
    let attempts = 0;
    const seenUserAgents: Array<string | null> = [];
    const retryRes = await fetchAllowlistedJson<{ ok: boolean }>(
      "https://crates.io/api/v1/crates/serde",
      {
        retryBaseDelayMs: 5,
        fetchImpl: async (_input, init) => {
          attempts++;
          seenUserAgents.push(new Headers(init?.headers).get("user-agent"));
          if (attempts === 1) {
            return new Response("rate limited", { status: 429, headers: { "Retry-After": "0" } });
          }
          if (attempts === 2) {
            return new Response("service unavailable", { status: 503 });
          }
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        },
      },
    );
    expect(attempts).toBe(3);
    expect(seenUserAgents).toEqual([
      PKGGUARD_USER_AGENT,
      PKGGUARD_USER_AGENT,
      PKGGUARD_USER_AGENT,
    ]);
    expect(retryRes.data?.ok).toBe(true);

    // Exhausted 503 throws OperationalFetchError (502)
    await expect(
      fetchAllowlistedJson("https://api.osv.dev/v1/query", {
        maxRetries: 1,
        retryBaseDelayMs: 1,
        fetchImpl: async () => new Response("down", { status: 503 }),
      }),
    ).rejects.toThrow(OperationalFetchError);

    // Declared Content-Length > 4 MiB fails closed with OperationalFetchError
    await expect(
      fetchAllowlistedJson("https://pypi.org/pypi/huge/json", {
        fetchImpl: async () =>
          new Response("{}", {
            status: 200,
            headers: { "Content-Length": String(MAX_UPSTREAM_RESPONSE_BYTES + 1) },
          }),
      }),
    ).rejects.toThrow(OperationalFetchError);

    // Streamed body exceeding maxBytes fails closed
    await expect(
      fetchAllowlistedJson("https://pypi.org/pypi/stream/json", {
        maxBytes: 16,
        fetchImpl: async () => new Response('{"data":"this payload exceeds sixteen bytes"}', { status: 200 }),
      }),
    ).rejects.toThrow(OperationalFetchError);
  });

  test("bundles exactly 200 unique popular packages per ecosystem and detects typosquatting accurately", () => {
    for (const eco of ["npm", "pypi", "cargo"] as const) {
      const list = POPULAR_PACKAGES_BY_ECOSYSTEM[eco];
      expect(list.length).toBe(200);
      expect(new Set(list.map((p) => p.toLowerCase())).size).toBe(200);
    }

    // Exact popular packages are NOT flagged (including PEP 503 / Cargo separator equivalence)
    expect(detectTyposquatting("npm", "lodash").suspicious).toBe(false);
    expect(detectTyposquatting("pypi", "requests").suspicious).toBe(false);
    expect(detectTyposquatting("pypi", "python_dateutil").suspicious).toBe(false);
    expect(detectTyposquatting("cargo", "serde-json").suspicious).toBe(false);

    // Edit-distance-1, transposition, homoglyph, and combosquatting ARE flagged
    const loadash = detectTyposquatting("npm", "loadash");
    expect(loadash.suspicious).toBe(true);
    expect(loadash.closest_matches[0]?.package).toBe("lodash");

    const reqeusts = detectTyposquatting("pypi", "reqeusts");
    expect(reqeusts.suspicious).toBe(true);
    expect(reqeusts.closest_matches[0]?.package).toBe("requests");
    expect(reqeusts.closest_matches[0]?.distance).toBe(1);

    const expr3ss = detectTyposquatting("npm", "expr3ss");
    expect(expr3ss.suspicious).toBe(true);
    expect(expr3ss.closest_matches[0]?.package).toBe("express");

    const requestsPy = detectTyposquatting("pypi", "requests-py");
    expect(requestsPy.suspicious).toBe(true);
    expect(requestsPy.closest_matches[0]?.reason).toBe("combosquatting_affix");

    const serdeRs = detectTyposquatting("cargo", "serd");
    expect(serdeRs.suspicious).toBe(true);
    expect(serdeRs.closest_matches[0]?.package).toBe("serde");

    // Scoped npm packages inspect unscoped tail while allowing exact popular tails (@types/lodash)
    const scopedTypo = detectTyposquatting("npm", "@evil/loadash");
    expect(scopedTypo.suspicious).toBe(true);
    expect(scopedTypo.closest_matches[0]?.package).toBe("lodash");

    const scopedHomoglyph = detectTyposquatting("npm", "@evil/expr3ss");
    expect(scopedHomoglyph.suspicious).toBe(true);
    expect(scopedHomoglyph.closest_matches[0]?.package).toBe("express");

    expect(detectTyposquatting("npm", "@types/lodash").suspicious).toBe(false);

    // Legitimate numeric format/protocol version suffixes are NOT false-flagged
    expect(detectTyposquatting("cargo", "serde_json5").suspicious).toBe(false);
    expect(detectTyposquatting("cargo", "http2").suspicious).toBe(false);
    expect(detectTyposquatting("npm", "oauth2").suspicious).toBe(false);
  });

  test("evaluates SPDX licenses, copyleft warnings, OR/AND deny policies, and CVSS v3.1 vectors deterministically", () => {
    const mit = assessLicense("MIT", ["GPL-3.0", "AGPL-3.0"]);
    expect(mit.category).toBe("permissive");
    expect(mit.copyleft_warning).toBe(false);
    expect(mit.denied_by_policy).toBe(false);

    const agpl = assessLicense("AGPL-3.0-only", ["AGPL-3.0"]);
    expect(agpl.category).toBe("network-copyleft");
    expect(agpl.copyleft_warning).toBe(true);
    expect(agpl.denied_by_policy).toBe(true);

    // Dual-licensed MIT OR GPL-3.0-only allows choosing MIT -> NOT denied by GPL-3.0 rule
    const dualOr = assessLicense("MIT OR GPL-3.0-only", ["GPL-3.0"]);
    expect(dualOr.category).toBe("permissive");
    expect(dualOr.copyleft_warning).toBe(false);
    expect(dualOr.denied_by_policy).toBe(false);

    // Conjunctive MIT AND GPL-3.0-only requires satisfying GPL-3.0 -> IS denied and warns copyleft
    const dualAnd = assessLicense("MIT AND GPL-3.0-only", ["GPL-3.0"]);
    expect(dualAnd.category).toBe("strong-copyleft");
    expect(dualAnd.copyleft_warning).toBe(true);
    expect(dualAnd.denied_by_policy).toBe(true);

    // Parenthesized nested SPDX expressions: (MIT OR Apache-2.0) AND GPL-3.0-only MUST be denied!
    const nestedRequiredGpl = assessLicense("(MIT OR Apache-2.0) AND GPL-3.0-only", ["GPL-3.0"]);
    expect(nestedRequiredGpl.spdx).toBe("(MIT OR Apache-2.0) AND GPL-3.0-only");
    expect(nestedRequiredGpl.category).toBe("strong-copyleft");
    expect(nestedRequiredGpl.copyleft_warning).toBe(true);
    expect(nestedRequiredGpl.denied_by_policy).toBe(true);
    expect(nestedRequiredGpl.matched_denied).toEqual(["GPL-3.0-only"]);

    // MIT OR (Apache-2.0 AND GPL-3.0-only) -> MIT branch satisfies without GPL -> NOT denied
    const nestedOptionalGpl = assessLicense("MIT OR (Apache-2.0 AND GPL-3.0-only)", ["GPL-3.0"]);
    expect(nestedOptionalGpl.category).toBe("permissive");
    expect(nestedOptionalGpl.copyleft_warning).toBe(false);
    expect(nestedOptionalGpl.denied_by_policy).toBe(false);

    // Precedence without parens: AND binds tighter than OR -> MIT OR (Apache-2.0 AND GPL-3.0-only)
    const precedenceOrAnd = assessLicense("MIT OR Apache-2.0 AND GPL-3.0-only", ["GPL-3.0"]);
    expect(precedenceOrAnd.category).toBe("permissive");
    expect(precedenceOrAnd.denied_by_policy).toBe(false);

    // Both OR branches contain a denied license -> denied_by_policy: true with both matched
    const allBranchesDenied = assessLicense(
      "((MIT AND AGPL-3.0-only) OR (Apache-2.0 AND GPL-3.0-only))",
      ["GPL-3.0", "AGPL-3.0"],
    );
    expect(allBranchesDenied.denied_by_policy).toBe(true);
    expect(allBranchesDenied.matched_denied).toEqual(["AGPL-3.0-only", "GPL-3.0-only"]);

    // One nested AND branch is clean -> NOT denied
    const oneCleanBranch = assessLicense(
      "(MIT AND Apache-2.0) OR (BSD-3-Clause AND GPL-3.0-only)",
      ["GPL-3.0"],
    );
    expect(oneCleanBranch.category).toBe("permissive");
    expect(oneCleanBranch.denied_by_policy).toBe(false);

    // WITH exception parsing
    const withException = assessLicense("GPL-2.0-only WITH Classpath-exception-2.0", ["GPL-2.0"]);
    expect(withException.spdx).toBe("GPL-2.0-only WITH Classpath-exception-2.0");
    expect(withException.denied_by_policy).toBe(true);
    expect(withException.matched_denied).toEqual(["GPL-2.0-only WITH Classpath-exception-2.0"]);

    // Malformed unbalanced parens -> unknown (never silently permissive)
    const malformed = assessLicense("(MIT AND GPL-3.0-only", ["GPL-3.0"]);
    expect(malformed.spdx).toBeNull();
    expect(malformed.category).toBe("unknown");

    // CVSS v3.1 vector scoring
    expect(calculateCvssV3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
    expect(calculateCvssV3BaseScore("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N")).toBe(6.1);
  });

  test("both root and Apify Dockerfiles copy LICENSE", async () => {
    const rootDf = await Bun.file("Dockerfile").text();
    const apifyDf = await Bun.file("apps/apify-actor/Dockerfile").text();
    expect(rootDf).toContain("COPY LICENSE ./LICENSE");
    expect(apifyDf).toContain("COPY LICENSE ./LICENSE");
  });
});
