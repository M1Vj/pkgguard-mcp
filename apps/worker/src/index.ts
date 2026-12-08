import {
  MAX_MCP_BATCH_SIZE,
  MCP_PROTOCOL_VERSION,
  PKGGUARD_SERVER_INFO,
  PkgGuardError,
  TOOL_DEFINITIONS,
  buildOpenApiSpec,
  handleMcpRequest,
  isPkgGuardToolName,
  runTool,
  validateMcpOrigin,
  validateToolInput,
  type FetchLike,
  type PkgGuardToolName,
} from "../../../packages/core/src/index.ts";
import {
  PRICING_CATALOG,
  evaluatePaymentGate,
  hasValidApiKeyHeader,
  isWithinFreeDemoBounds,
  resolvePaymentMode,
  settleX402Payment,
  type WorkerEnv,
  type X402SettlementContext,
} from "./paymentGate.ts";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, X-API-Key, X-RapidAPI-Proxy-Secret, PAYMENT-SIGNATURE, Mcp-Session-Id, MCP-Protocol-Version",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
};

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

export interface CreateWorkerHandlerOptions {
  fetchImpl?: FetchLike;
  facilitatorFetchImpl?: FetchLike;
  timeoutMs?: number;
  retryBaseDelayMs?: number;
}

export function buildDiscoveryManifest(origin: string) {
  return {
    name: PKGGUARD_SERVER_INFO.name,
    version: PKGGUARD_SERVER_INFO.version,
    protocolVersion: MCP_PROTOCOL_VERSION,
    description:
      "Deterministic supply-chain security, OSV CVE, license policy, and typosquatting audit MCP server emitting SHA-256 hashed pkgguard_receipt_v1 receipts.",
    transport: "streamable-http",
    endpoints: {
      mcp: `${origin}/mcp`,
      rest: `${origin}/v1/{tool}`,
      openapi: `${origin}/openapi.json`,
      health: `${origin}/health`,
    },
    pricing: Object.values(PRICING_CATALOG),
    tools: TOOL_DEFINITIONS.map((tool) => ({
      name: tool.name,
      title: tool.title,
      description: tool.description,
      inputSchema: tool.inputSchema,
    })),
  };
}

function extractMcpToolCalls(
  payload: unknown,
): Array<{ batchIndex: number; tool: PkgGuardToolName; args: unknown }> {
  const items = Array.isArray(payload) ? payload : [payload];
  const calls: Array<{ batchIndex: number; tool: PkgGuardToolName; args: unknown }> = [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const hasId = Object.prototype.hasOwnProperty.call(obj, "id") && obj["id"] !== undefined;
    if (!hasId) continue;
    if (obj["jsonrpc"] === "2.0" && obj["method"] === "tools/call") {
      const params = obj["params"];
      if (params && typeof params === "object" && !Array.isArray(params)) {
        const name = (params as Record<string, unknown>)["name"];
        if (typeof name === "string" && isPkgGuardToolName(name)) {
          calls.push({
            batchIndex: i,
            tool: name,
            args: (params as Record<string, unknown>)["arguments"] ?? {},
          });
        }
      }
    }
  }
  return calls;
}

export function createWorkerHandler(options: CreateWorkerHandlerOptions = {}) {
  const execOpts = {
    fetchImpl: options.fetchImpl,
    timeoutMs: options.timeoutMs,
    retryBaseDelayMs: options.retryBaseDelayMs,
  };

  return {
    async fetch(request: Request, env: WorkerEnv = {}): Promise<Response> {
      const url = new URL(request.url);
      const path = url.pathname;

      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }

      if (request.method === "GET" && (path === "/" || path === "/health")) {
        return jsonResponse({
          service: PKGGUARD_SERVER_INFO.name,
          version: PKGGUARD_SERVER_INFO.version,
          status: "ok",
          payment_mode: resolvePaymentMode(env),
          discovery: `${url.origin}/.well-known/mcp.json`,
          openapi: `${url.origin}/openapi.json`,
          mcp_endpoint: `${url.origin}/mcp`,
          pricing: Object.values(PRICING_CATALOG),
        });
      }

      if (request.method === "GET" && path === "/openapi.json") {
        return jsonResponse(buildOpenApiSpec(url.origin));
      }

      if (request.method === "GET" && path === "/.well-known/mcp.json") {
        return jsonResponse(buildDiscoveryManifest(url.origin));
      }

      // MCP 2025-03-26 Streamable HTTP: GET /mcp is not supported -> 405 Method Not Allowed with Allow: POST
      if (path === "/mcp" && request.method !== "POST") {
        return jsonResponse(
          { error: "METHOD_NOT_ALLOWED", message: "Streamable HTTP MCP endpoint requires POST /mcp." },
          405,
          { Allow: "POST" },
        );
      }

      // REST endpoint: POST /v1/:tool
      if (request.method === "POST" && path.startsWith("/v1/")) {
        const toolName = path.slice("/v1/".length);
        if (!isPkgGuardToolName(toolName)) {
          return jsonResponse(
            {
              error: "UNKNOWN_TOOL",
              message: `Unknown audit tool '${toolName}'.`,
              available_tools: TOOL_DEFINITIONS.map((t) => t.name),
            },
            404,
          );
        }

        let body: unknown;
        try {
          body = await request.json();
        } catch {
          return jsonResponse({ error: "INVALID_JSON", message: "Request body must be valid JSON." }, 400);
        }

        // Validate REST input schema BEFORE payment gate so semantically invalid requests fail unbilled with 400
        try {
          validateToolInput(toolName, body);
        } catch (error) {
          if (error instanceof PkgGuardError) {
            return jsonResponse({ error: error.code, message: error.message }, error.statusCode);
          }
          const message = error instanceof Error ? error.message : String(error);
          return jsonResponse({ error: "INVALID_INPUT", message }, 400);
        }

        const gate = await evaluatePaymentGate({
          request,
          tool: toolName,
          args: body,
          env,
          facilitatorFetchImpl: options.facilitatorFetchImpl,
        });
        if (!gate.allowed && gate.response) {
          return gate.response;
        }

        try {
          const receipt = await runTool(toolName, body, execOpts);
          const extraHeaders: Record<string, string> = {};
          if (gate.settlement) {
            const settlement = await settleX402Payment(gate.settlement);
            if (!settlement.settled && settlement.response) {
              return settlement.response;
            }
            if (settlement.paymentResponseHeader) {
              extraHeaders["PAYMENT-RESPONSE"] = settlement.paymentResponseHeader;
            }
          }
          return jsonResponse(receipt, 200, extraHeaders);
        } catch (error) {
          if (error instanceof PkgGuardError) {
            return jsonResponse({ error: error.code, message: error.message }, error.statusCode);
          }
          const message = error instanceof Error ? error.message : String(error);
          return jsonResponse({ error: "INTERNAL_ERROR", message }, 500);
        }
      }

      // Streamable HTTP MCP endpoint: POST /mcp
      if (request.method === "POST" && path === "/mcp") {
        const originCheck = validateMcpOrigin(
          request.headers.get("origin"),
          env.PKGGUARD_ALLOWED_ORIGINS,
        );
        if (!originCheck.ok) {
          return jsonResponse(
            { error: "FORBIDDEN_ORIGIN", message: originCheck.message },
            403,
          );
        }

        let payload: unknown;
        try {
          payload = await request.json();
        } catch {
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32700, message: "Parse error: request body must be valid JSON." },
            },
            400,
          );
        }

        if (Array.isArray(payload) && payload.length > MAX_MCP_BATCH_SIZE) {
          return jsonResponse(
            {
              jsonrpc: "2.0",
              id: null,
              error: {
                code: -32600,
                message: `Invalid Request: JSON-RPC batch exceeds maximum size of ${MAX_MCP_BATCH_SIZE} requests.`,
              },
            },
            400,
          );
        }

        let pendingSettlement: X402SettlementContext | undefined;
        let paidBatchIndex: number | undefined;
        const mode = resolvePaymentMode(env);
        const toolCalls = extractMcpToolCalls(payload);
        if (mode !== "disabled" && toolCalls.length > 0) {
          const validToolCalls = toolCalls.filter((call) => {
            try {
              validateToolInput(call.tool, call.args);
              return true;
            } catch {
              return false;
            }
          });
          const paidCalls = validToolCalls.filter(
            (call) => !isWithinFreeDemoBounds(call.tool, call.args),
          );
          if (paidCalls.length === 1) {
            const call = paidCalls[0]!;
            const gate = await evaluatePaymentGate({
              request,
              tool: call.tool,
              args: call.args,
              env,
              facilitatorFetchImpl: options.facilitatorFetchImpl,
            });
            if (!gate.allowed && gate.response) {
              return gate.response;
            }
            pendingSettlement = gate.settlement;
            paidBatchIndex = call.batchIndex;
          } else if (paidCalls.length > 1) {
            const apiKeyAllowed =
              (mode === "api_key" || mode === "hybrid") &&
              (await hasValidApiKeyHeader(request.headers, env));
            if (!apiKeyAllowed) {
              return jsonResponse(
                {
                  error: "BATCH_PAID_CALL_LIMIT",
                  message:
                    "Batch requests may include at most one x402-paid tools/call per HTTP request; send separate requests or authenticate with an API key.",
                },
                400,
              );
            }
          }
        }

        let paidToolSucceeded = false;
        const rpcResponse = await handleMcpRequest(payload, {
          ...execOpts,
          onToolSucceeded: (_tool, _receipt, meta) => {
            if (paidBatchIndex !== undefined && meta?.batchIndex === paidBatchIndex) {
              paidToolSucceeded = true;
            }
          },
        });
        if (rpcResponse === null) {
          return new Response(null, { status: 202, headers: CORS_HEADERS });
        }
        const extraHeaders: Record<string, string> = {};
        if (pendingSettlement && paidToolSucceeded) {
          const settlement = await settleX402Payment(pendingSettlement);
          if (!settlement.settled && settlement.response) {
            return settlement.response;
          }
          if (settlement.paymentResponseHeader) {
            extraHeaders["PAYMENT-RESPONSE"] = settlement.paymentResponseHeader;
          }
        }
        return jsonResponse(rpcResponse, 200, extraHeaders);
      }

      return jsonResponse({ error: "NOT_FOUND", message: `Route not found: ${request.method} ${path}` }, 404);
    },
  };
}

export default createWorkerHandler();
