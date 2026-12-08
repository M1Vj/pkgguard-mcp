import { canonicalizeJson } from "./receipt.ts";
import { auditManifestSbom } from "./tools/auditManifestSbom.ts";
import { auditPackage } from "./tools/auditPackage.ts";
import { checkOsvVulnerabilities } from "./tools/checkOsvVulnerabilities.ts";
import { comparePackageHealth } from "./tools/comparePackageHealth.ts";
import { validateToolInput } from "./validation.ts";
import {
  InvalidInputError,
  PkgGuardError,
  type AuditManifestSbomInput,
  type AuditPackageInput,
  type CheckOsvVulnerabilitiesInput,
  type ComparePackageHealthInput,
  type PkgGuardReceiptV1,
  type PkgGuardToolName,
  type ToolExecutionOptions,
} from "./types.ts";

export const PKGGUARD_SERVER_INFO = {
  name: "pkgguard-mcp",
  version: "1.0.0",
} as const;

export const MCP_PROTOCOL_VERSION = "2025-03-26" as const;
export const MAX_MCP_BATCH_SIZE = 10 as const;

/**
 * Validate HTTP Origin header on Streamable HTTP /mcp endpoints per MCP 2025-03-26 security guidance.
 * - Absent Origin header (null) is allowed (non-browser CLI/SDK/agent callers).
 * - Present Origin header must be a strict http:// or https:// origin (no path, query, fragment, credentials, or "null").
 * - If allowedOriginsRaw is configured (comma-separated origins, or "*"), origin must match the allowlist.
 */
export function validateMcpOrigin(
  originHeader: string | null,
  allowedOriginsRaw?: string,
): { ok: true } | { ok: false; message: string } {
  if (originHeader === null) {
    return { ok: true };
  }

  const trimmed = originHeader.trim();
  if (!trimmed || trimmed.toLowerCase() === "null") {
    return {
      ok: false,
      message: "Invalid or opaque Origin header ('null'/empty) rejected on /mcp endpoint.",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      ok: false,
      message: `Malformed Origin header '${trimmed}' rejected on /mcp endpoint.`,
    };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return {
      ok: false,
      message: `Unsupported Origin protocol '${parsed.protocol}' rejected on /mcp endpoint.`,
    };
  }

  if (parsed.username || parsed.password || parsed.origin !== trimmed) {
    return {
      ok: false,
      message: `Malformed Origin header '${trimmed}' (must be exact scheme://host[:port]) rejected on /mcp endpoint.`,
    };
  }

  const rawAllow = (allowedOriginsRaw ?? "").trim();
  if (rawAllow) {
    const entries = rawAllow
      .split(",")
      .map((entry) => entry.trim())
      .filter(Boolean);
    if (!entries.includes("*")) {
      const allowedSet = new Set<string>();
      for (const entry of entries) {
        try {
          allowedSet.add(new URL(entry).origin);
        } catch {
          // ignore malformed allowlist entry (fail closed)
        }
      }
      if (!allowedSet.has(parsed.origin)) {
        return {
          ok: false,
          message: `Origin '${parsed.origin}' is not in PKGGUARD_ALLOWED_ORIGINS.`,
        };
      }
    }
  }

  return { ok: true };
}

export interface McpToolDefinition {
  name: PkgGuardToolName;
  title: string;
  description: string;
  annotations: {
    readOnlyHint: true;
    destructiveHint: false;
    idempotentHint: true;
    openWorldHint: true;
  };
  inputSchema: Record<string, unknown>;
}

const BASELINE_SCHEMA_PROPERTIES = {
  baseline_finding_ids: {
    type: "array",
    items: { type: "string" },
    description:
      "Optional array of finding IDs from a prior receipt to compute new/open/resolved diff_vs_baseline.",
  },
  baseline_receipt: {
    type: "object",
    properties: {
      findings: {
        type: "array",
        items: {
          type: "object",
          properties: { id: { type: "string" } },
          required: ["id"],
        },
      },
    },
    description: "Optional prior pkgguard_receipt_v1 object for baseline diffing.",
  },
  timestamp_utc: {
    type: "string",
    description: "Optional ISO-8601 UTC timestamp override for reproducible receipts.",
  },
};

const ECOSYSTEM_SCHEMA = {
  type: "string",
  enum: ["npm", "pypi", "cargo"],
  description: "Package ecosystem: npm, pypi, or cargo.",
};

const FAIL_ON_SEVERITY_SCHEMA = {
  type: "string",
  enum: ["critical", "high", "medium", "low"],
  default: "high",
  description: "Minimum OSV vulnerability severity that triggers an error finding (default: high).",
};

const DENY_LICENSES_SCHEMA = {
  type: "array",
  maxItems: 50,
  items: { type: "string" },
  description: "Optional SPDX license deny list (e.g. ['GPL-3.0', 'AGPL-3.0']).",
};

export const TOOL_DEFINITIONS: readonly McpToolDefinition[] = [
  {
    name: "audit_package",
    title: "Audit Single Package (CVE, License, Deprecation & Typosquatting)",
    description:
      "Audit an npm, PyPI, or Cargo package against official registry metadata, api.osv.dev, api.deps.dev, and bundled top-200 typosquatting detection, emitting a SHA-256 pkgguard_receipt_v1.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["ecosystem", "name"],
      properties: {
        ecosystem: ECOSYSTEM_SCHEMA,
        name: { type: "string", description: "Package name (e.g. 'lodash', 'requests', 'serde')." },
        version: {
          type: "string",
          description: "Optional exact version to audit (defaults to latest stable release).",
        },
        deny_licenses: DENY_LICENSES_SCHEMA,
        include_scorecard: {
          type: "boolean",
          default: true,
          description: "Whether to query api.deps.dev/v3 for OpenSSF Scorecard metrics.",
        },
        fail_on_severity: FAIL_ON_SEVERITY_SCHEMA,
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
  {
    name: "audit_manifest_sbom",
    title: "Audit Manifest SBOM (package.json, requirements.txt, Cargo.toml)",
    description:
      "Parse a package.json, requirements.txt, or Cargo.toml manifest (up to 100 dependencies), run a single batched OSV vulnerability scan plus bounded SPDX license policy checks, and return a baseline-diffable pkgguard_receipt_v1.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["manifest_type", "manifest_content"],
      properties: {
        manifest_type: {
          type: "string",
          enum: ["package.json", "requirements.txt", "Cargo.toml"],
          description: "Manifest format to parse.",
        },
        manifest_content: {
          type: "string",
          description: "Raw text content of package.json, requirements.txt, or Cargo.toml (up to 100 dependencies).",
        },
        include_dev_dependencies: {
          type: "boolean",
          default: true,
          description: "Whether to include devDependencies / dev-dependencies (default: true).",
        },
        deny_licenses: DENY_LICENSES_SCHEMA,
        check_licenses: {
          type: "boolean",
          default: true,
          description: "Whether to perform bounded deps.dev/registry SPDX license policy checks (default: true).",
        },
        fail_on_severity: FAIL_ON_SEVERITY_SCHEMA,
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
  {
    name: "check_osv_vulnerabilities",
    title: "Batch OSV Vulnerability Lookup",
    description:
      "Deterministic batch vulnerability lookup for up to 100 { ecosystem, name, version } tuples against api.osv.dev/v1/querybatch, returning severity counts and recommended upgrade versions.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["packages"],
      properties: {
        packages: {
          type: "array",
          minItems: 1,
          maxItems: 100,
          items: {
            type: "object",
            additionalProperties: false,
            required: ["ecosystem", "name", "version"],
            properties: {
              ecosystem: ECOSYSTEM_SCHEMA,
              name: { type: "string" },
              version: { type: "string" },
            },
          },
        },
        fail_on_severity: FAIL_ON_SEVERITY_SCHEMA,
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
  {
    name: "compare_package_health",
    title: "Compare Package Health Side-by-Side",
    description:
      "Compare 2 to 5 candidate npm, PyPI, or Cargo packages on OSV vulnerabilities, license compatibility, release recency, deprecation status, typosquatting, and OpenSSF Scorecard, emitting a deterministic ranked table.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["packages"],
      properties: {
        packages: {
          type: "array",
          minItems: 2,
          maxItems: 5,
          items: {
            type: "object",
            additionalProperties: false,
            required: ["ecosystem", "name"],
            properties: {
              ecosystem: ECOSYSTEM_SCHEMA,
              name: { type: "string" },
              version: { type: "string" },
            },
          },
        },
        deny_licenses: DENY_LICENSES_SCHEMA,
        ...BASELINE_SCHEMA_PROPERTIES,
      },
    },
  },
];

export const TOOL_NAMES: readonly PkgGuardToolName[] = TOOL_DEFINITIONS.map((t) => t.name);

export function isPkgGuardToolName(value: string): value is PkgGuardToolName {
  return (TOOL_NAMES as readonly string[]).includes(value);
}

export async function runTool(
  name: PkgGuardToolName,
  args: unknown,
  options: ToolExecutionOptions = {},
): Promise<PkgGuardReceiptV1<any>> {
  validateToolInput(name, args);
  switch (name) {
    case "audit_package":
      return auditPackage(args as AuditPackageInput, options);
    case "audit_manifest_sbom":
      return auditManifestSbom(args as AuditManifestSbomInput, options);
    case "check_osv_vulnerabilities":
      return checkOsvVulnerabilities(args as CheckOsvVulnerabilitiesInput, options);
    case "compare_package_health":
      return comparePackageHealth(args as ComparePackageHealthInput, options);
    default: {
      const exhaustive: never = name;
      throw new InvalidInputError(`Unknown tool: ${String(exhaustive)}`);
    }
  }
}

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface McpHandlerOptions extends ToolExecutionOptions {
  onToolSucceeded?: (
    tool: PkgGuardToolName,
    receipt: PkgGuardReceiptV1<any>,
    meta?: { batchIndex: number; id: string | number | null },
  ) => Promise<void> | void;
}

async function handleSingleMcpRequest(
  payload: unknown,
  options: McpHandlerOptions = {},
  batchIndex = 0,
): Promise<JsonRpcResponse | null> {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid JSON-RPC request object" },
    };
  }

  const req = payload as Partial<JsonRpcRequest>;
  const hasId =
    Object.prototype.hasOwnProperty.call(payload, "id") &&
    (payload as Record<string, unknown>)["id"] !== undefined;
  const id = hasId ? (req.id ?? null) : null;

  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Request must specify jsonrpc: '2.0' and string method" },
    };
  }

  // Per JSON-RPC 2.0 & MCP 2025-03-26: any object without "id" is a notification -> no response (null)
  if (!hasId) {
    return null;
  }

  if (req.method === "notifications/initialized" || req.method.startsWith("notifications/")) {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: PKGGUARD_SERVER_INFO,
      },
    };
  }

  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: TOOL_DEFINITIONS,
      },
    };
  }

  if (req.method === "tools/call") {
    const params = req.params;
    if (!params || typeof params !== "object" || typeof params["name"] !== "string") {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "tools/call requires params.name string" },
      };
    }

    const toolName = params["name"];
    if (!isPkgGuardToolName(toolName)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown tool: '${toolName}'` },
      };
    }

    const toolArgs = params["arguments"] ?? {};
    try {
      validateToolInput(toolName, toolArgs);
      const receipt = await runTool(toolName, toolArgs, {
        fetchImpl: options.fetchImpl,
        timeoutMs: options.timeoutMs,
        retryBaseDelayMs: options.retryBaseDelayMs,
      });
      if (options.onToolSucceeded) {
        await options.onToolSucceeded(toolName, receipt, { batchIndex, id });
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: canonicalizeJson(receipt),
            },
          ],
          structuredContent: receipt,
          isError: false,
        },
      };
    } catch (error) {
      if (error instanceof PkgGuardError) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify({ error: error.code, message: error.message }),
              },
            ],
            isError: true,
          },
        };
      }
      const message = error instanceof Error ? error.message : String(error);
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32603, message },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: '${req.method}'` },
  };
}

export function handleMcpRequest(
  payload: unknown[],
  options?: McpHandlerOptions,
): Promise<JsonRpcResponse | JsonRpcResponse[] | null>;
export function handleMcpRequest(
  payload: Record<string, unknown>,
  options?: McpHandlerOptions,
): Promise<JsonRpcResponse | null>;
export function handleMcpRequest(
  payload: unknown,
  options?: McpHandlerOptions,
): Promise<JsonRpcResponse | JsonRpcResponse[] | null>;
export async function handleMcpRequest(
  payload: unknown,
  options: McpHandlerOptions = {},
): Promise<JsonRpcResponse | JsonRpcResponse[] | null> {
  if (Array.isArray(payload)) {
    if (payload.length === 0) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request: empty JSON-RPC batch array" },
      };
    }
    if (payload.length > MAX_MCP_BATCH_SIZE) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
          message: `Invalid Request: JSON-RPC batch exceeds maximum size of ${MAX_MCP_BATCH_SIZE} requests`,
        },
      };
    }
    const responses: JsonRpcResponse[] = [];
    for (let i = 0; i < payload.length; i++) {
      const res = await handleSingleMcpRequest(payload[i], options, i);
      if (res !== null) {
        responses.push(res);
      }
    }
    return responses.length > 0 ? responses : null;
  }
  return handleSingleMcpRequest(payload, options, 0);
}
