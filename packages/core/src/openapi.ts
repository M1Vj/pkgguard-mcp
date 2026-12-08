import { PKGGUARD_SERVER_INFO, TOOL_DEFINITIONS } from "./mcp.ts";

export function buildOpenApiSpec(serverOrigin: string): Record<string, unknown> {
  const origin = serverOrigin.replace(/\/$/, "");

  const toolPaths: Record<string, unknown> = {};
  const requestSchemas: Record<string, unknown> = {};

  for (const tool of TOOL_DEFINITIONS) {
    const schemaName = `${tool.name}_request`;
    requestSchemas[schemaName] = tool.inputSchema;

    toolPaths[`/v1/${tool.name}`] = {
      post: {
        operationId: tool.name,
        summary: tool.title,
        description: tool.description,
        tags: ["Supply-Chain Audits"],
        security: [
          { bearerAuth: [] },
          { apiKeyAuth: [] },
          { rapidApiProxySecret: [] },
          { x402PaymentSignature: [] },
        ],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { $ref: `#/components/schemas/${schemaName}` },
            },
          },
        },
        responses: {
          "200": {
            description: "Deterministic SHA-256 hashed pkgguard_receipt_v1 audit receipt.",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/PkgGuardReceiptV1" },
              },
            },
          },
          "400": {
            description: "Invalid input payload (zero charge).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "401": {
            description: "Missing or invalid API key.",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "402": {
            description: "Payment required (x402 v2 PAYMENT-REQUIRED header or Apify charge limit).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "403": {
            description: "Forbidden upstream host/protocol or disallowed Origin header (zero charge).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "502": {
            description: "Upstream registry/OSV/deps.dev operational failure (zero charge).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
          "504": {
            description: "Upstream registry/OSV/deps.dev timeout (zero charge).",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/ErrorResponse" },
              },
            },
          },
        },
      },
    };
  }

  return {
    openapi: "3.0.2",
    info: {
      title: "PkgGuard MCP API",
      version: PKGGUARD_SERVER_INFO.version,
      description:
        "Deterministic npm, PyPI, and Cargo supply-chain security & license audit API and MCP server querying official api.osv.dev, api.deps.dev, registry.npmjs.org, pypi.org, and crates.io endpoints to emit canonical SHA-256 hashed pkgguard_receipt_v1 receipts.",
      license: {
        name: "MIT",
        url: "https://opensource.org/licenses/MIT",
      },
    },
    servers: [
      {
        url: origin,
        description: "PkgGuard MCP Server",
      },
    ],
    paths: {
      "/health": {
        get: {
          operationId: "get_health",
          summary: "Service health and pricing metadata",
          tags: ["Discovery"],
          responses: {
            "200": {
              description: "Service health status and tool catalog.",
              content: {
                "application/json": {
                  schema: { type: "object" },
                },
              },
            },
          },
        },
      },
      "/.well-known/mcp.json": {
        get: {
          operationId: "get_mcp_discovery",
          summary: "MCP Streamable HTTP discovery manifest",
          tags: ["Discovery"],
          responses: {
            "200": {
              description: "MCP discovery manifest listing protocol version, endpoints, and tools.",
              content: {
                "application/json": {
                  schema: { type: "object" },
                },
              },
            },
          },
        },
      },
      "/openapi.json": {
        get: {
          operationId: "get_openapi_spec",
          summary: "OpenAPI 3.0.2 schema document",
          tags: ["Discovery"],
          responses: {
            "200": {
              description: "OpenAPI 3.0.2 JSON specification for RapidAPI and REST clients.",
              content: {
                "application/json": {
                  schema: { type: "object" },
                },
              },
            },
          },
        },
      },
      "/mcp": {
        post: {
          operationId: "mcp_jsonrpc",
          summary: "MCP 2025-03-26 Streamable HTTP JSON-RPC 2.0 endpoint",
          tags: ["MCP"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  oneOf: [
                    { type: "object" },
                    { type: "array", items: { type: "object" } },
                  ],
                },
              },
            },
          },
          responses: {
            "200": {
              description: "JSON-RPC 2.0 response object or batch response array.",
              content: {
                "application/json": {
                  schema: {
                    oneOf: [
                      { type: "object" },
                      { type: "array", items: { type: "object" } },
                    ],
                  },
                },
              },
            },
            "202": {
              description: "Accepted JSON-RPC notification (empty body).",
            },
          },
        },
      },
      ...toolPaths,
    },
    components: {
      securitySchemes: {
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          description: "Bearer API key (validated against PKGGUARD_API_KEYS_SHA256).",
        },
        apiKeyAuth: {
          type: "apiKey",
          in: "header",
          name: "X-API-Key",
          description: "API key header (validated against PKGGUARD_API_KEYS_SHA256).",
        },
        rapidApiProxySecret: {
          type: "apiKey",
          in: "header",
          name: "X-RapidAPI-Proxy-Secret",
          description: "RapidAPI proxy secret header (validated against PKGGUARD_API_KEYS_SHA256).",
        },
        x402PaymentSignature: {
          type: "apiKey",
          in: "header",
          name: "PAYMENT-SIGNATURE",
          description: "Base64-encoded x402 v2 PaymentPayload header.",
        },
      },
      schemas: {
        ...requestSchemas,
        PkgGuardFinding: {
          type: "object",
          required: ["id", "severity", "locator", "message", "remediation"],
          properties: {
            id: { type: "string" },
            severity: { type: "string", enum: ["error", "warning", "info"] },
            locator: { type: "string" },
            message: { type: "string" },
            remediation: { type: "string" },
          },
        },
        BaselineDiff: {
          type: "object",
          required: ["new", "open", "resolved"],
          properties: {
            new: { type: "array", items: { type: "string" } },
            open: { type: "array", items: { type: "string" } },
            resolved: { type: "array", items: { type: "string" } },
          },
        },
        NotTestedItem: {
          type: "object",
          required: ["item", "reason"],
          properties: {
            item: { type: "string" },
            reason: { type: "string" },
          },
        },
        PkgGuardReceiptV1: {
          type: "object",
          required: [
            "schema_version",
            "tool",
            "timestamp_utc",
            "target_hash",
            "status",
            "summary",
            "data",
            "findings",
            "diff_vs_baseline",
            "not_tested",
            "receipt_sha256",
          ],
          properties: {
            schema_version: { type: "string", enum: ["pkgguard_receipt_v1"] },
            tool: {
              type: "string",
              enum: [
                "audit_package",
                "audit_manifest_sbom",
                "check_osv_vulnerabilities",
                "compare_package_health",
              ],
            },
            timestamp_utc: { type: "string", format: "date-time" },
            target_hash: { type: "string", pattern: "^[a-f0-9]{64}$" },
            status: { type: "string", enum: ["pass", "fail", "partial"] },
            summary: { type: "string" },
            data: { type: "object" },
            findings: {
              type: "array",
              items: { $ref: "#/components/schemas/PkgGuardFinding" },
            },
            diff_vs_baseline: {
              nullable: true,
              allOf: [{ $ref: "#/components/schemas/BaselineDiff" }],
            },
            not_tested: {
              type: "array",
              items: { $ref: "#/components/schemas/NotTestedItem" },
            },
            receipt_sha256: { type: "string", pattern: "^[a-f0-9]{64}$" },
          },
        },
        ErrorResponse: {
          type: "object",
          required: ["error", "message"],
          properties: {
            error: { type: "string" },
            message: { type: "string" },
          },
        },
      },
    },
  };
}
