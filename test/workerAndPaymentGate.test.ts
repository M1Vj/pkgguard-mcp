import { describe, expect, test } from "bun:test";
import { createWorkerHandler } from "../apps/worker/src/index.ts";
import {
  buildPaymentRequiredPayload,
  type PaymentRequiredPayload,
  type WorkerEnv,
  type X402PaymentRequirement,
} from "../apps/worker/src/paymentGate.ts";
import {
  sha256Hex,
  verifyReceiptHash,
  type FetchLike,
  type PkgGuardReceiptV1,
  type PkgGuardToolName,
} from "../packages/core/src/index.ts";
import { createMockUpstreamFetch } from "./fixtures/mockUpstream.ts";

function decodeBase64Json<T>(header: string | null): T {
  expect(header).toBeTruthy();
  return JSON.parse(atob(header!)) as T;
}

function encodeBase64Json(value: unknown): string {
  return btoa(JSON.stringify(value));
}

function makeValidPaymentSignature(
  tool: PkgGuardToolName,
  resourceUrl: string,
  env: WorkerEnv,
  overrides: {
    x402Version?: unknown;
    accepted?: Record<string, unknown>;
    payload?: unknown;
  } = {},
): string {
  const reqPayload = buildPaymentRequiredPayload(tool, resourceUrl, env, "req");
  const accepted = overrides.accepted ?? reqPayload.accepts[0];
  return encodeBase64Json({
    x402Version: overrides.x402Version !== undefined ? overrides.x402Version : 2,
    resource: reqPayload.resource,
    accepted,
    payload:
      overrides.payload !== undefined
        ? overrides.payload
        : {
            signature: "0xdeadbeef0123456789",
            authorization: { from: "0xpayer", to: reqPayload.accepts[0].payTo },
          },
  });
}

function createStrictMockFacilitator(options: {
  verifyResult?: { status?: number; body: Record<string, unknown> };
  settleResult?: { status?: number; body: Record<string, unknown> };
  onCall?: (url: string, body: Record<string, unknown>) => void;
}): FetchLike {
  return async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const parsed = JSON.parse(typeof init?.body === "string" ? init.body : "{}") as Record<string, unknown>;
    if (parsed["x402Version"] !== 2 || !parsed["paymentPayload"] || !parsed["paymentRequirements"]) {
      return new Response(JSON.stringify({ error: "Invalid x402 v2 payload" }), { status: 400 });
    }
    options.onCall?.(url, parsed);

    if (url.endsWith("/verify")) {
      const cfg = options.verifyResult ?? { status: 200, body: { isValid: true } };
      return new Response(JSON.stringify(cfg.body), {
        status: cfg.status ?? 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.endsWith("/settle")) {
      const cfg = options.settleResult ?? {
        status: 200,
        body: { success: true, transaction: "0xtxabc123", network: "eip155:8453" },
      };
      return new Response(JSON.stringify(cfg.body), {
        status: cfg.status ?? 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("not found", { status: 404 });
  };
}

describe("Cloudflare Worker, OpenAPI 3.0.2, x402 v2 & RapidAPI/API-Key Payment Gate", () => {
  const secretKey = "pkgguard_live_test_key_2026";

  test("serves /health, /.well-known/mcp.json, /openapi.json, free demo <= 3 OSV packages, and x402 v2 402 above free cap", async () => {
    const keyHash = await sha256Hex(secretKey);
    const { fetchImpl } = createMockUpstreamFetch();
    const env: WorkerEnv = {
      PKGGUARD_PAYMENT_MODE: "hybrid",
      PKGGUARD_X402_PAY_TO: "0x1111111111111111111111111111111111111111",
      PKGGUARD_X402_NETWORK: "eip155:8453",
      PKGGUARD_X402_FACILITATOR_URL: "https://facilitator.example",
      PKGGUARD_API_KEYS_SHA256: keyHash,
    };

    const worker = createWorkerHandler({ fetchImpl });

    // Discovery routes always free
    const healthRes = await worker.fetch(new Request("https://pkgguard.example/health"), env);
    expect(healthRes.status).toBe(200);
    const wellKnownRes = await worker.fetch(new Request("https://pkgguard.example/.well-known/mcp.json"), env);
    expect(wellKnownRes.status).toBe(200);
    const manifest = (await wellKnownRes.json()) as { tools: unknown[]; endpoints: { openapi: string } };
    expect(manifest.tools.length).toBe(4);
    expect(manifest.endpoints.openapi).toBe("https://pkgguard.example/openapi.json");

    // GET /openapi.json -> OpenAPI 3.0.2 for RapidAPI
    const openApiRes = await worker.fetch(new Request("https://pkgguard.example/openapi.json"), env);
    expect(openApiRes.status).toBe(200);
    const openApi = (await openApiRes.json()) as { openapi: string; paths: Record<string, unknown> };
    expect(openApi.openapi).toBe("3.0.2");
    expect(openApi.paths["/v1/audit_package"]).toBeDefined();

    // Free demo tier: check_osv_vulnerabilities with <= 3 packages
    const freeRes = await worker.fetch(
      new Request("https://pkgguard.example/v1/check_osv_vulnerabilities", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          packages: [{ ecosystem: "npm", name: "zod", version: "3.24.1" }],
        }),
      }),
      env,
    );
    expect(freeRes.status).toBe(200);
    const freeReceipt = (await freeRes.json()) as PkgGuardReceiptV1;
    expect(freeReceipt.status).toBe("pass");
    expect(await verifyReceiptHash(freeReceipt)).toBe(true);

    // Paid tier: 4 packages without payment header -> strict x402 v2 402
    const gatedUrl = "https://pkgguard.example/v1/check_osv_vulnerabilities";
    const gatedRes = await worker.fetch(
      new Request(gatedUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          packages: [
            { ecosystem: "npm", name: "zod", version: "3.24.1" },
            { ecosystem: "npm", name: "lodash", version: "4.17.21" },
            { ecosystem: "pypi", name: "requests", version: "2.32.3" },
            { ecosystem: "cargo", name: "serde", version: "1.0.215" },
          ],
        }),
      }),
      env,
    );
    expect(gatedRes.status).toBe(402);
    const parsedHeader = decodeBase64Json<PaymentRequiredPayload>(
      gatedRes.headers.get("PAYMENT-REQUIRED"),
    );
    const parsedBody = (await gatedRes.json()) as PaymentRequiredPayload;
    expect(parsedBody).toEqual(parsedHeader);
    expect(parsedHeader.x402Version).toBe(2);
    expect(parsedHeader.accepts[0].amount).toBe("5000");
    expect(parsedHeader.accepts[0].payTo).toBe("0x1111111111111111111111111111111111111111");
  });

  test("enforces x402 v2 /verify + /settle, RapidAPI proxy secret & Bearer key, and ZERO /settle on InvalidInputError or OperationalFetchError", async () => {
    const keyHash = await sha256Hex(secretKey);
    const env: WorkerEnv = {
      PKGGUARD_PAYMENT_MODE: "hybrid",
      PKGGUARD_X402_PAY_TO: "0x2222222222222222222222222222222222222222",
      PKGGUARD_X402_NETWORK: "eip155:8453",
      PKGGUARD_X402_FACILITATOR_URL: "https://facilitator.example",
      PKGGUARD_API_KEYS_SHA256: keyHash,
    };

    const { fetchImpl } = createMockUpstreamFetch();
    const restUrl = "https://pkgguard.example/v1/audit_package";
    const validSig = makeValidPaymentSignature("audit_package", restUrl, env);

    // 1. Valid x402 v2 /verify + /settle -> 200 with PAYMENT-RESPONSE
    const calls: string[] = [];
    const okWorker = createWorkerHandler({
      fetchImpl,
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => calls.push(url),
        settleResult: { body: { success: true, transaction: "0xtx999", network: "eip155:8453" } },
      }),
    });
    const okRes = await okWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
        body: JSON.stringify({ ecosystem: "npm", name: "zod", version: "3.24.1" }),
      }),
      env,
    );
    expect(okRes.status).toBe(200);
    expect(calls).toEqual(["https://facilitator.example/verify", "https://facilitator.example/settle"]);
    const payResp = decodeBase64Json<{ success: boolean; transaction: string }>(
      okRes.headers.get("PAYMENT-RESPONSE"),
    );
    expect(payResp.transaction).toBe("0xtx999");

    // 2. RapidAPI X-RapidAPI-Proxy-Secret header -> 200 without x402
    const rapidRes = await okWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-RapidAPI-Proxy-Secret": secretKey,
        },
        body: JSON.stringify({ ecosystem: "npm", name: "zod", version: "3.24.1" }),
      }),
      env,
    );
    expect(rapidRes.status).toBe(200);

    // 3. InvalidInputError (400) validated BEFORE payment gate -> ZERO /verify, ZERO /settle, and 400 even without payment header
    const invalidCalls: string[] = [];
    const invalidWorker = createWorkerHandler({
      fetchImpl,
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => invalidCalls.push(url),
      }),
    });
    const invalidRes = await invalidWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
        body: JSON.stringify({ ecosystem: "npm", name: "../bad-name" }),
      }),
      env,
    );
    expect(invalidRes.status).toBe(400);
    expect(invalidCalls).toEqual([]); // Validated BEFORE payment gate: ZERO /verify and ZERO /settle

    const unauthInvalidRes = await invalidWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ecosystem: "invalid", name: "zod" }),
      }),
      env,
    );
    expect(unauthInvalidRes.status).toBe(400); // Fails unbilled with 400 rather than 402!

    // 4. OperationalFetchError (502) -> ZERO /settle
    const downCalls: string[] = [];
    const downWorker = createWorkerHandler({
      fetchImpl: async () => {
        throw new Error("ECONNRESET");
      },
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => downCalls.push(url),
      }),
    });
    const downRes = await downWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
        body: JSON.stringify({ ecosystem: "npm", name: "zod", version: "3.24.1" }),
      }),
      env,
    );
    expect(downRes.status).toBe(502);
    expect(downCalls).toEqual(["https://facilitator.example/verify"]); // ZERO /settle

    // 5. Mixed free+paid MCP batch where paid item fails -> ZERO /settle
    const mixedCalls: string[] = [];
    const mixedWorker = createWorkerHandler({
      fetchImpl: async (input) => {
        const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (u.includes("api.osv.dev/v1/querybatch")) {
          return new Response(JSON.stringify({ results: [{}] }), { status: 200 });
        }
        throw new Error("registry unreachable");
      },
      facilitatorFetchImpl: createStrictMockFacilitator({
        onCall: (url) => mixedCalls.push(url),
      }),
    });
    const mcpUrl = "https://pkgguard.example/mcp";
    const mcpSig = makeValidPaymentSignature("audit_package", mcpUrl, env);
    const mixedRes = await mixedWorker.fetch(
      new Request(mcpUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": mcpSig },
        body: JSON.stringify([
          {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: {
              name: "check_osv_vulnerabilities",
              arguments: { packages: [{ ecosystem: "npm", name: "zod", version: "3.24.1" }] },
            },
          },
          {
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: {
              name: "audit_package",
              arguments: { ecosystem: "npm", name: "zod" },
            },
          },
        ]),
      }),
      env,
    );
    expect(mixedRes.status).toBe(200);
    expect(mixedRes.headers.get("PAYMENT-RESPONSE")).toBeNull();
    expect(mixedCalls).toEqual(["https://facilitator.example/verify"]); // ZERO /settle

    // 6. MCP 2025-03-26 GET /mcp -> 405, ID-less notification -> 202, api_key mode -> 401
    const getMcp = await okWorker.fetch(new Request(mcpUrl, { method: "GET" }), env);
    expect(getMcp.status).toBe(405);
    expect(getMcp.headers.get("Allow")).toBe("POST");

    const notifMcp = await okWorker.fetch(
      new Request(mcpUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      }),
      env,
    );
    expect(notifMcp.status).toBe(202);
    expect(await notifMcp.text()).toBe("");

    const apiKeyOnlyRes = await okWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ecosystem: "npm", name: "zod" }),
      }),
      { PKGGUARD_PAYMENT_MODE: "api_key", PKGGUARD_API_KEYS_SHA256: keyHash },
    );
    expect(apiKeyOnlyRes.status).toBe(401);
    expect(apiKeyOnlyRes.headers.get("WWW-Authenticate")).toContain("Bearer");
  });

  test("enforces MCP batch cap <= 10 (400), Origin header validation (403), and x402 settlement network verification (402)", async () => {
    const { fetchImpl } = createMockUpstreamFetch();
    const env: WorkerEnv = {
      PKGGUARD_PAYMENT_MODE: "x402",
      PKGGUARD_X402_PAY_TO: "0x3333333333333333333333333333333333333333",
      PKGGUARD_X402_NETWORK: "eip155:8453",
      PKGGUARD_X402_FACILITATOR_URL: "https://facilitator.example",
      PKGGUARD_ALLOWED_ORIGINS: "https://app.pkgguard.dev",
    };

    const mcpUrl = "https://pkgguard.example/mcp";
    const restUrl = "https://pkgguard.example/v1/audit_package";
    const wrongNetWorker = createWorkerHandler({
      fetchImpl,
      facilitatorFetchImpl: createStrictMockFacilitator({
        settleResult: {
          body: { success: true, transaction: "0xtxwrongnet", network: "eip155:1" },
        },
      }),
    });

    // 1. Batch > 10 rejected with 400
    const batch11 = Array.from({ length: 11 }, (_, i) => ({
      jsonrpc: "2.0",
      id: i + 1,
      method: "ping",
    }));
    const batchRes = await wrongNetWorker.fetch(
      new Request(mcpUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(batch11),
      }),
      env,
    );
    expect(batchRes.status).toBe(400);

    // 2. Origin header validation: malformed 'null' and non-allowlisted origin -> 403; allowlisted & absent -> 200
    const nullOriginRes = await wrongNetWorker.fetch(
      new Request(mcpUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "null" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      env,
    );
    expect(nullOriginRes.status).toBe(403);

    const disallowedOriginRes = await wrongNetWorker.fetch(
      new Request(mcpUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://evil.example" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      env,
    );
    expect(disallowedOriginRes.status).toBe(403);

    const allowedOriginRes = await wrongNetWorker.fetch(
      new Request(mcpUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://app.pkgguard.dev" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      env,
    );
    expect(allowedOriginRes.status).toBe(200);

    // 3. x402 /settle network mismatch -> fails closed with 402
    const validSig = makeValidPaymentSignature("audit_package", restUrl, env);
    const mismatchRes = await wrongNetWorker.fetch(
      new Request(restUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
        body: JSON.stringify({ ecosystem: "npm", name: "zod", version: "3.24.1" }),
      }),
      env,
    );
    expect(mismatchRes.status).toBe(402);
    const mismatchBody = (await mismatchRes.json()) as { error: string };
    expect(mismatchBody.error).toContain("does not match required network");
  });
});
