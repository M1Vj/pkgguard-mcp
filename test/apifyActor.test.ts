import { describe, expect, test } from "bun:test";
import {
  createApifyChargeEvent,
  createApifyStandbyHandler,
  detectStandbyMode,
  resolveStandbyPort,
  runSingleActorMode,
  startActorEntrypoint,
  type ApifyPpeEventName,
  type ApifySdkLike,
} from "../apps/apify-actor/src/main.ts";
import {
  InvalidInputError,
  OperationalFetchError,
  PkgGuardError,
  verifyReceiptHash,
  type PkgGuardReceiptV1,
} from "../packages/core/src/index.ts";
import { createMockUpstreamFetch } from "./fixtures/mockUpstream.ts";

describe("Apify Standby & Single-Run Pay-Per-Event Actor", () => {
  test("real pinned apify@3.8.0 package exports Actor.charge, Actor.fail, Actor.exit, Actor.init, Actor.getInput, Actor.pushData", async () => {
    const apifyMod = await import("apify");
    expect(apifyMod.Actor).toBeDefined();
    expect(typeof apifyMod.Actor.charge).toBe("function");
    expect(typeof apifyMod.Actor.fail).toBe("function");
    expect(typeof apifyMod.Actor.exit).toBe("function");
    expect(typeof apifyMod.Actor.init).toBe("function");
    expect(typeof apifyMod.Actor.getInput).toBe("function");
    expect(typeof apifyMod.Actor.pushData).toBe("function");
  });

  test("charges exact PPE event once on success and triggers ZERO charges on invalid input, operational fetch error, OpenAPI, or discovery", async () => {
    const charges: Array<{ eventName: ApifyPpeEventName; count: number }> = [];
    const { fetchImpl } = createMockUpstreamFetch({
      throwNetworkErrorFor: /crates\.io/,
    });

    const handler = createApifyStandbyHandler({
      chargeEvent: (eventName, count) => {
        charges.push({ eventName, count });
      },
      fetchImpl,
      retryBaseDelayMs: 1,
    });

    // Readiness probe -> 200, 0 charges
    const probeRes = await handler.fetch(
      new Request("http://localhost:4321/", {
        headers: { "x-apify-container-server-readiness-probe": "1" },
      }),
    );
    expect(probeRes.status).toBe(200);
    expect(charges).toEqual([]);

    // OpenAPI 3.0.2 discovery route -> 200, 0 charges
    const openapiRes = await handler.fetch(new Request("http://localhost:4321/openapi.json"));
    expect(openapiRes.status).toBe(200);
    const openapiJson = (await openapiRes.json()) as { openapi: string };
    expect(openapiJson.openapi).toBe("3.0.2");
    expect(charges).toEqual([]);

    // GET /mcp -> 405 Method Not Allowed with Allow: POST
    const getMcpRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", { method: "GET" }),
    );
    expect(getMcpRes.status).toBe(405);
    expect(getMcpRes.headers.get("Allow")).toBe("POST");

    // ID-less ping -> 202 Accepted (empty body), 0 charges
    const notifPingRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
      }),
    );
    expect(notifPingRes.status).toBe(202);
    expect(await notifPingRes.text()).toBe("");
    expect(charges).toEqual([]);

    // Invalid input via REST -> 400, 0 charges
    const invalidRestRes = await handler.fetch(
      new Request("http://localhost:4321/v1/audit_package", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ecosystem: "npm" }), // missing name
      }),
    );
    expect(invalidRestRes.status).toBe(400);
    expect(charges).toEqual([]);

    // Invalid input via MCP -> isError: true, 0 charges
    const invalidMcpRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "compare_package_health", arguments: { packages: [{ ecosystem: "npm", name: "zod" }] } },
        }),
      }),
    );
    expect(invalidMcpRes.status).toBe(200);
    const invalidBody = (await invalidMcpRes.json()) as { result: { isError: boolean } };
    expect(invalidBody.result.isError).toBe(true);
    expect(charges).toEqual([]);

    // Operational upstream error (crates.io throws) via REST -> 502, 0 charges
    const opFailRes = await handler.fetch(
      new Request("http://localhost:4321/v1/audit_package", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ecosystem: "cargo", name: "serde" }),
      }),
    );
    expect(opFailRes.status).toBe(502);
    expect(charges).toEqual([]);

    // Valid MCP tools/call -> charges package-audit once
    const validMcpRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "audit_package",
            arguments: { ecosystem: "npm", name: "zod", version: "3.24.1" },
          },
        }),
      }),
    );
    expect(validMcpRes.status).toBe(200);
    const validMcpBody = (await validMcpRes.json()) as {
      result: { structuredContent: PkgGuardReceiptV1; isError: boolean };
    };
    expect(validMcpBody.result.isError).toBe(false);
    expect(await verifyReceiptHash(validMcpBody.result.structuredContent)).toBe(true);
    expect(charges).toEqual([{ eventName: "package-audit", count: 1 }]);

    // Valid REST call for SBOM -> charges sbom-audit once
    const sbomRes = await handler.fetch(
      new Request("http://localhost:4321/v1/audit_manifest_sbom", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          manifest_type: "package.json",
          manifest_content: JSON.stringify({ dependencies: { zod: "^3.24.1" } }),
        }),
      }),
    );
    expect(sbomRes.status).toBe(200);
    expect(charges).toEqual([
      { eventName: "package-audit", count: 1 },
      { eventName: "sbom-audit", count: 1 },
    ]);
  });

  test("single-run failure calls Actor.fail(), does NOT call Actor.exit(), and triggers ZERO charges", async () => {
    const { fetchImpl } = createMockUpstreamFetch();
    let initCalled = false;
    let exitCalled = false;
    const failMessages: string[] = [];
    let chargeCalls = 0;

    const failSdk: ApifySdkLike = {
      Actor: {
        init: async () => {
          initCalled = true;
        },
        exit: async () => {
          exitCalled = true;
        },
        fail: async (msg?: string) => {
          failMessages.push(msg ?? "");
        },
        getInput: async () =>
          ({
            tool: "check_osv_vulnerabilities",
            arguments: { packages: [] }, // invalid empty packages
          }) as never,
        pushData: async () => {},
        charge: async () => {
          chargeCalls++;
          return { eventChargeLimitReached: false, chargedCount: 1 };
        },
      },
    };

    await expect(
      startActorEntrypoint({
        loadSdk: async () => failSdk,
        env: { APIFY_IS_AT_HOME: "1" },
        fetchImpl,
      }),
    ).rejects.toThrow(InvalidInputError);

    expect(initCalled).toBe(true);
    expect(failMessages.length).toBe(1);
    expect(exitCalled).toBe(false);
    expect(chargeCalls).toBe(0);

    // Single-run success calls Actor.exit() and does NOT call Actor.fail()
    let okExitCalled = false;
    let okFailCalled = false;
    let okChargeCalls = 0;
    const okSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {
          okExitCalled = true;
        },
        fail: async () => {
          okFailCalled = true;
        },
        getInput: async () =>
          ({
            tool: "check_osv_vulnerabilities",
            arguments: {
              packages: [{ ecosystem: "npm", name: "zod", version: "3.24.1" }],
            },
          }) as never,
        pushData: async () => {},
        charge: async () => {
          okChargeCalls++;
          return { eventChargeLimitReached: false, chargedCount: 1 };
        },
      },
    };

    await startActorEntrypoint({
      loadSdk: async () => okSdk,
      env: { APIFY_IS_AT_HOME: "1" },
      fetchImpl,
    });
    expect(okExitCalled).toBe(true);
    expect(okFailCalled).toBe(false);
    expect(okChargeCalls).toBe(1);
  });

  test("ACTOR_WEB_SERVER_PORT selects Standby mode and respects port priority and single-run override", async () => {
    expect(detectStandbyMode({ ACTOR_WEB_SERVER_PORT: "4321" })).toBe(true);
    expect(detectStandbyMode({ ACTOR_STANDBY_PORT: "8080" })).toBe(true);
    expect(detectStandbyMode({ APIFY_META_ORIGIN: "STANDBY" })).toBe(true);
    expect(detectStandbyMode({ PKGGUARD_ACTOR_MODE: "standby" })).toBe(true);
    expect(
      detectStandbyMode({
        APIFY_IS_AT_HOME: "1",
        APIFY_META_ORIGIN: "WEB",
        ACTOR_WEB_SERVER_PORT: "4321",
      }),
    ).toBe(false);
    expect(
      detectStandbyMode({
        ACTOR_WEB_SERVER_PORT: "4321",
        PKGGUARD_ACTOR_MODE: "single-run",
      }),
    ).toBe(false);
    expect(detectStandbyMode({})).toBe(false);

    expect(
      resolveStandbyPort({
        ACTOR_WEB_SERVER_PORT: "5001",
        ACTOR_STANDBY_PORT: "5002",
        APIFY_CONTAINER_PORT: "5003",
      }),
    ).toBe(5001);
    expect(resolveStandbyPort({ ACTOR_STANDBY_PORT: "5002", APIFY_CONTAINER_PORT: "5003" })).toBe(5002);
    expect(resolveStandbyPort({ APIFY_CONTAINER_PORT: "5003" })).toBe(5003);
    expect(resolveStandbyPort({})).toBe(4321);

    const boundPorts: number[] = [];
    const standbySdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        fail: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => ({ eventChargeLimitReached: false, chargedCount: 1 }),
      },
    };
    await startActorEntrypoint({
      loadSdk: async () => standbySdk,
      env: { ACTOR_WEB_SERVER_PORT: "4399" },
      serve: (port) => {
        boundPorts.push(port);
      },
    });
    expect(boundPorts).toEqual([4399]);
  });

  test("fails closed with 402 when Actor.charge is missing, null, missing chargedCount, or undercharged; delivers receipt on final budget unit", async () => {
    const { fetchImpl } = createMockUpstreamFetch();

    // 1. Missing Actor.charge at startup -> throws
    const brokenSdk = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
      },
    } as unknown as ApifySdkLike;
    expect(() => createApifyChargeEvent(brokenSdk, { APIFY_IS_AT_HOME: "1" })).toThrow(/Actor\.charge/);

    // 2. null charge result -> 402
    const nullChargeSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => null,
      },
    };
    const nullCharge = createApifyChargeEvent(nullChargeSdk, { APIFY_IS_AT_HOME: "1" });
    await expect(nullCharge("package-audit", 1)).rejects.toThrow(PkgGuardError);

    // 3. chargedCount < count -> 402 APIFY_CHARGE_UNDERCHARGED
    const underchargedSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => ({ eventChargeLimitReached: false, chargedCount: 0 }),
      },
    };
    const undercharge = createApifyChargeEvent(underchargedSdk, { APIFY_IS_AT_HOME: "1" });
    try {
      await undercharge("package-audit", 1);
      expect.unreachable("Expected PkgGuardError");
    } catch (error) {
      expect(error).toBeInstanceOf(PkgGuardError);
      expect((error as PkgGuardError).code).toBe("APIFY_CHARGE_UNDERCHARGED");
      expect((error as PkgGuardError).statusCode).toBe(402);
    }

    // 4. eventChargeLimitReached: true with chargedCount: 0 -> 402 and no pushData
    const limitSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => ({ eventChargeLimitReached: true, chargedCount: 0 }),
      },
    };
    const pushed: PkgGuardReceiptV1[] = [];
    await expect(
      runSingleActorMode({
        input: {
          tool: "audit_package",
          arguments: { ecosystem: "npm", name: "zod", version: "3.24.1" },
        },
        chargeEvent: createApifyChargeEvent(limitSdk, { APIFY_IS_AT_HOME: "1" }),
        pushData: (item) => {
          pushed.push(item);
        },
        fetchImpl,
      }),
    ).rejects.toThrow(PkgGuardError);
    expect(pushed.length).toBe(0);

    // 5. Final budget unit: eventChargeLimitReached: true WITH chargedCount: 1 -> succeeds
    const finalUnitSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async () => ({ eventChargeLimitReached: true, chargedCount: 1 }),
      },
    };
    const finalPushed: PkgGuardReceiptV1[] = [];
    const finalReceipt = await runSingleActorMode({
      input: {
        tool: "audit_package",
        arguments: { ecosystem: "npm", name: "zod", version: "3.24.1" },
      },
      chargeEvent: createApifyChargeEvent(finalUnitSdk, { APIFY_IS_AT_HOME: "1" }),
      pushData: (item) => {
        finalPushed.push(item);
      },
      fetchImpl,
    });
    expect(finalReceipt.status).toBe("pass");
    expect(finalPushed.length).toBe(1);

    // 6. Missing SDK in production or without PKGGUARD_APIFY_OFFLINE_DEV=1 fails closed
    await expect(
      startActorEntrypoint({ loadSdk: async () => null, env: { ACTOR_WEB_SERVER_PORT: "4321" } }),
    ).rejects.toThrow(/failing closed/i);
    await expect(
      startActorEntrypoint({ loadSdk: async () => null, env: {} }),
    ).rejects.toThrow(/PKGGUARD_APIFY_OFFLINE_DEV=1/);
  });

  test("triggers ZERO charges on OperationalFetchError in single-run mode", async () => {
    const charges: Array<{ eventName: ApifyPpeEventName; count: number }> = [];
    const pushed: PkgGuardReceiptV1[] = [];

    await expect(
      runSingleActorMode({
        input: {
          tool: "audit_package",
          arguments: { ecosystem: "npm", name: "zod" },
        },
        fetchImpl: async () => {
          throw new Error("socket hang up");
        },
        chargeEvent: (eventName, count) => {
          charges.push({ eventName, count });
        },
        pushData: (item) => {
          pushed.push(item);
        },
      }),
    ).rejects.toThrow(OperationalFetchError);

    expect(charges).toEqual([]);
    expect(pushed).toEqual([]);
  });

  test("forwards apify-request-id to Actor.charge in Standby mode, enforces MCP batch cap <= 10 & Origin validation, and defines webServerMcpPath in both actor.json files", async () => {
    const { fetchImpl } = createMockUpstreamFetch();
    const recordedCharges: Array<{ eventName: string; count?: number; requestId?: string }> = [];
    const mockSdk: ApifySdkLike = {
      Actor: {
        init: async () => {},
        exit: async () => {},
        getInput: async () => null,
        pushData: async () => {},
        charge: async (params) => {
          recordedCharges.push(params);
          return { eventChargeLimitReached: false, chargedCount: params.count ?? 1 };
        },
      },
    };

    const chargeEvent = createApifyChargeEvent(mockSdk, { APIFY_IS_AT_HOME: "1" });
    const handler = createApifyStandbyHandler({
      chargeEvent,
      allowedOrigins: "https://console.apify.com",
      fetchImpl,
    });

    // 1. Forward apify-request-id on REST /v1/:tool
    const restRes = await handler.fetch(
      new Request("http://localhost:4321/v1/audit_package", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "apify-request-id": "req-standby-rest-001",
        },
        body: JSON.stringify({ ecosystem: "npm", name: "zod", version: "3.24.1" }),
      }),
    );
    expect(restRes.status).toBe(200);

    // 2. Forward apify-request-id on MCP /mcp
    const mcpRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://console.apify.com",
          "apify-request-id": "req-standby-mcp-002",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "audit_package",
            arguments: { ecosystem: "npm", name: "zod", version: "3.24.1" },
          },
        }),
      }),
    );
    expect(mcpRes.status).toBe(200);
    expect(recordedCharges).toEqual([
      { eventName: "package-audit", count: 1, requestId: "req-standby-rest-001" },
      { eventName: "package-audit", count: 1, requestId: "req-standby-mcp-002" },
    ]);

    // 3. Disallowed Origin -> 403, zero additional charges
    const badOriginRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://evil.example" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
      }),
    );
    expect(badOriginRes.status).toBe(403);

    // 4. Batch > 10 -> 400, zero additional charges
    const batch11 = Array.from({ length: 11 }, (_, i) => ({
      jsonrpc: "2.0",
      id: i + 1,
      method: "ping",
    }));
    const overBatchRes = await handler.fetch(
      new Request("http://localhost:4321/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(batch11),
      }),
    );
    expect(overBatchRes.status).toBe(400);
    expect(recordedCharges.length).toBe(2);

    // 5. Both .actor/actor.json files specify "webServerMcpPath": "/mcp"
    const rootActorJson = JSON.parse(await Bun.file(".actor/actor.json").text()) as {
      webServerMcpPath?: string;
    };
    const appActorJson = JSON.parse(await Bun.file("apps/apify-actor/.actor/actor.json").text()) as {
      webServerMcpPath?: string;
    };
    expect(rootActorJson.webServerMcpPath).toBe("/mcp");
    expect(appActorJson.webServerMcpPath).toBe("/mcp");
  });
});
