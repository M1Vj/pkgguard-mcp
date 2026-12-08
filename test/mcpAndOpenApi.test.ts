import { describe, expect, test } from "bun:test";
import {
  MAX_MCP_BATCH_SIZE,
  MCP_PROTOCOL_VERSION,
  buildOpenApiSpec,
  canonicalizeJson,
  handleMcpRequest,
  sha256Hex,
  validateMcpOrigin,
  verifyReceiptHash,
  type JsonRpcResponse,
  type PkgGuardReceiptV1,
} from "../packages/core/src/index.ts";
import { createMockUpstreamFetch } from "./fixtures/mockUpstream.ts";

describe("MCP 2025-03-26 JSON-RPC 2.0 Handler & OpenAPI 3.0.2 Spec", () => {
  test("handles initialize, notifications/initialized, ping, tools/list, and tools/call end-to-end", async () => {
    const { fetchImpl } = createMockUpstreamFetch();

    // 1. initialize
    const init = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
    });
    expect(init?.error).toBeUndefined();
    const initResult = init?.result as { protocolVersion: string; serverInfo: { name: string } };
    expect(initResult.protocolVersion).toBe(MCP_PROTOCOL_VERSION);
    expect(initResult.serverInfo.name).toBe("pkgguard-mcp");

    // 2. notifications/initialized -> null
    const notif = await handleMcpRequest({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    expect(notif).toBeNull();

    // 3. tools/list
    const list = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    const tools = (list?.result as { tools: Array<{ name: string; inputSchema: Record<string, unknown> }> }).tools;
    expect(tools.map((t) => t.name)).toEqual([
      "audit_package",
      "audit_manifest_sbom",
      "check_osv_vulnerabilities",
      "compare_package_health",
    ]);
    for (const tool of tools) {
      expect(tool.inputSchema["type"]).toBe("object");
    }

    // 4. tools/call
    const call = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "audit_package",
          arguments: {
            ecosystem: "npm",
            name: "zod",
            version: "3.24.1",
            timestamp_utc: "2026-12-08T00:00:00.000Z",
          },
        },
      },
      { fetchImpl },
    );
    const callResult = call?.result as {
      isError: boolean;
      content: Array<{ type: string; text: string }>;
      structuredContent: PkgGuardReceiptV1;
    };
    expect(callResult.isError).toBe(false);
    expect(callResult.structuredContent.status).toBe("pass");
    expect(await verifyReceiptHash(callResult.structuredContent)).toBe(true);
    expect(JSON.parse(callResult.content[0]!.text).receipt_sha256).toBe(
      callResult.structuredContent.receipt_sha256,
    );

    // 5. Unknown tool -> -32602
    const unknown = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "nonexistent_tool", arguments: {} },
    });
    expect(unknown?.error?.code).toBe(-32602);
  });

  test("canonicalizeJson preserves __proto__ own property verbatim and sorts '10' before '2'", async () => {
    const parsed = JSON.parse('{"__proto__":{"polluted":true},"2":"two","10":"ten","a":1}');
    const canonical = canonicalizeJson(parsed);
    expect(canonical).toBe('{"10":"ten","2":"two","__proto__":{"polluted":true},"a":1}');

    const withoutProto = JSON.parse('{"2":"two","10":"ten","a":1}');
    expect(canonicalizeJson(withoutProto)).toBe('{"10":"ten","2":"two","a":1}');
    expect(await sha256Hex(canonical)).not.toBe(await sha256Hex(canonicalizeJson(withoutProto)));
  });

  test("MCP 2025-03-26 returns null for any ID-less JSON-RPC object and supports JSON-RPC 2.0 batch arrays", async () => {
    expect(await handleMcpRequest({ jsonrpc: "2.0", method: "ping" })).toBeNull();
    expect(await handleMcpRequest({ jsonrpc: "2.0", method: "tools/list" })).toBeNull();

    const emptyBatch = (await handleMcpRequest([])) as JsonRpcResponse;
    expect(emptyBatch.error?.code).toBe(-32600);
    expect(emptyBatch.id).toBeNull();

    const mixedBatch = (await handleMcpRequest([
      { jsonrpc: "2.0", id: 10, method: "ping" },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", method: "ping" },
      { jsonrpc: "2.0", id: 11, method: "tools/list" },
    ])) as JsonRpcResponse[];
    expect(Array.isArray(mixedBatch)).toBe(true);
    expect(mixedBatch.length).toBe(2);
    expect(mixedBatch[0]!.id).toBe(10);
    expect(mixedBatch[1]!.id).toBe(11);

    const allNotifs = await handleMcpRequest([
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", method: "ping" },
    ]);
    expect(allNotifs).toBeNull();

    // Batch exceeding MAX_MCP_BATCH_SIZE (10) -> -32600
    const oversizedBatch = Array.from({ length: MAX_MCP_BATCH_SIZE + 1 }, (_, i) => ({
      jsonrpc: "2.0",
      id: i + 1,
      method: "ping",
    }));
    const rejected = (await handleMcpRequest(oversizedBatch)) as JsonRpcResponse;
    expect(rejected.error?.code).toBe(-32600);
    expect(rejected.error?.message).toContain(String(MAX_MCP_BATCH_SIZE));

    // Origin header validation helper
    expect(validateMcpOrigin(null).ok).toBe(true);
    expect(validateMcpOrigin("https://claude.ai").ok).toBe(true);
    expect(validateMcpOrigin("null").ok).toBe(false);
    expect(validateMcpOrigin("not-a-url").ok).toBe(false);
    expect(validateMcpOrigin("https://evil.example/with-path").ok).toBe(false);
    expect(validateMcpOrigin("file:///etc/passwd").ok).toBe(false);
    expect(validateMcpOrigin("https://app.pkgguard.dev", "https://app.pkgguard.dev").ok).toBe(true);
    expect(validateMcpOrigin("https://other.example", "https://app.pkgguard.dev").ok).toBe(false);
  });

  test("generates a RapidAPI-compatible OpenAPI 3.0.2 specification with 403 error responses, all 4 REST audit paths, MCP route, and security schemes", () => {
    const spec = buildOpenApiSpec("https://pkgguard-mcp.example/") as {
      openapi: string;
      jsonSchemaDialect?: unknown;
      info: Record<string, unknown>;
      servers: Array<{ url: string }>;
      paths: Record<string, { post?: { responses?: Record<string, unknown> } }>;
      components: {
        securitySchemes: Record<string, unknown>;
        schemas: Record<string, { properties?: Record<string, Record<string, unknown>> }>;
      };
    };

    expect(spec.openapi).toBe("3.0.2");
    expect(spec.jsonSchemaDialect).toBeUndefined();
    expect(spec.info["summary"]).toBeUndefined();
    expect(spec.servers[0]?.url).toBe("https://pkgguard-mcp.example");
    expect(Object.keys(spec.paths).sort()).toEqual([
      "/.well-known/mcp.json",
      "/health",
      "/mcp",
      "/openapi.json",
      "/v1/audit_manifest_sbom",
      "/v1/audit_package",
      "/v1/check_osv_vulnerabilities",
      "/v1/compare_package_health",
    ]);
    for (const toolPath of [
      "/v1/audit_package",
      "/v1/audit_manifest_sbom",
      "/v1/check_osv_vulnerabilities",
      "/v1/compare_package_health",
    ]) {
      expect(spec.paths[toolPath]?.post?.responses?.["403"]).toBeDefined();
    }
    const receiptSchema = spec.components.schemas["PkgGuardReceiptV1"];
    expect(receiptSchema?.properties?.["schema_version"]?.["const"]).toBeUndefined();
    expect(receiptSchema?.properties?.["schema_version"]?.["enum"]).toEqual(["pkgguard_receipt_v1"]);
    expect(receiptSchema?.properties?.["diff_vs_baseline"]?.["nullable"]).toBe(true);
    expect(spec.components.securitySchemes["rapidApiProxySecret"]).toBeDefined();
    expect(spec.components.securitySchemes["x402PaymentSignature"]).toBeDefined();
    expect(spec.components.schemas["PkgGuardReceiptV1"]).toBeDefined();
    expect(spec.components.schemas["audit_package_request"]).toBeDefined();
    expect(spec.components.schemas["audit_manifest_sbom_request"]).toBeDefined();
    expect(spec.components.schemas["check_osv_vulnerabilities_request"]).toBeDefined();
    expect(spec.components.schemas["compare_package_health_request"]).toBeDefined();
  });
});
