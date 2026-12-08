#!/usr/bin/env bun
import {
  PKGGUARD_SERVER_INFO,
  PkgGuardError,
  TOOL_DEFINITIONS,
  buildOpenApiSpec,
  handleMcpRequest,
  isPkgGuardToolName,
  runTool,
  type FetchLike,
  type PkgGuardToolName,
} from "../../../packages/core/src/index.ts";

const TOOL_ALIASES: Record<string, PkgGuardToolName> = {
  package: "audit_package",
  "audit-package": "audit_package",
  sbom: "audit_manifest_sbom",
  "manifest-sbom": "audit_manifest_sbom",
  osv: "check_osv_vulnerabilities",
  "osv-check": "check_osv_vulnerabilities",
  compare: "compare_package_health",
  "compare-health": "compare_package_health",
};

function resolveToolName(raw: string): PkgGuardToolName | null {
  if (isPkgGuardToolName(raw)) return raw;
  return TOOL_ALIASES[raw] ?? null;
}

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readFile: (path: string) => Promise<string>;
  fetchImpl?: FetchLike;
  timeoutMs?: number;
  retryBaseDelayMs?: number;
}

const USAGE_TEXT = `PkgGuard MCP CLI v${PKGGUARD_SERVER_INFO.version}

Usage:
  pkgguard audit <tool> [--input <file.json> | --json '<json>'] [--baseline <receipt.json>] [--pretty]
  pkgguard mcp-stdio
  pkgguard list-tools
  pkgguard openapi [--origin <https://...>]

Tools:
  audit_package             (aliases: package, audit-package)
  audit_manifest_sbom       (aliases: sbom, manifest-sbom)
  check_osv_vulnerabilities (aliases: osv, osv-check)
  compare_package_health    (aliases: compare, compare-health)

Exit codes:
  0  Audit passed
  1  Audit failed or partial
  2  Input, usage, allowlist block, or operational fetch error
`;

export async function runCli(argv: string[], io: CliIo): Promise<number> {
  const [command, ...rest] = argv;

  if (!command || command === "-h" || command === "--help" || command === "help") {
    io.stdout(USAGE_TEXT);
    return 0;
  }

  if (command === "list-tools") {
    io.stdout(`${JSON.stringify(TOOL_DEFINITIONS, null, 2)}\n`);
    return 0;
  }

  if (command === "openapi") {
    let origin = "https://pkgguard-mcp.bjmabansag22.workers.dev";
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === "--origin") {
        const next = rest[++i];
        if (!next) {
          io.stderr("Error: --origin requires a URL.\n");
          return 2;
        }
        origin = next;
      } else {
        io.stderr(`Error: unrecognized flag '${rest[i]}'.\n`);
        return 2;
      }
    }
    io.stdout(`${JSON.stringify(buildOpenApiSpec(origin), null, 2)}\n`);
    return 0;
  }

  if (command === "audit") {
    const rawTool = rest[0];
    if (!rawTool) {
      io.stderr("Error: missing tool name. Run 'pkgguard --help' for usage.\n");
      return 2;
    }

    const toolName = resolveToolName(rawTool);
    if (!toolName) {
      io.stderr(`Error: unknown tool '${rawTool}'.\n`);
      return 2;
    }

    let inputPath: string | null = null;
    let inlineJson: string | null = null;
    let baselinePath: string | null = null;
    let pretty = false;

    for (let i = 1; i < rest.length; i++) {
      const arg = rest[i]!;
      if (arg === "--input") {
        inputPath = rest[++i] ?? null;
        if (!inputPath) {
          io.stderr("Error: --input requires a file path.\n");
          return 2;
        }
      } else if (arg === "--json") {
        inlineJson = rest[++i] ?? null;
        if (inlineJson === null) {
          io.stderr("Error: --json requires a JSON payload string.\n");
          return 2;
        }
      } else if (arg === "--baseline") {
        baselinePath = rest[++i] ?? null;
        if (!baselinePath) {
          io.stderr("Error: --baseline requires a receipt JSON file path.\n");
          return 2;
        }
      } else if (arg === "--pretty") {
        pretty = true;
      } else {
        io.stderr(`Error: unrecognized flag '${arg}'.\n`);
        return 2;
      }
    }

    if ((inputPath && inlineJson) || (!inputPath && !inlineJson)) {
      io.stderr("Error: specify exactly one of --input <file.json> or --json '<json>'.\n");
      return 2;
    }

    let parsedArgs: Record<string, unknown>;
    try {
      const rawJson = inputPath ? await io.readFile(inputPath) : inlineJson!;
      const value = JSON.parse(rawJson);
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        io.stderr("Error: input JSON must be an object.\n");
        return 2;
      }
      parsedArgs = { ...(value as Record<string, unknown>) };
    } catch (error) {
      io.stderr(`Error reading/parsing input JSON: ${error instanceof Error ? error.message : String(error)}\n`);
      return 2;
    }

    if (baselinePath) {
      try {
        const baselineRaw = await io.readFile(baselinePath);
        const baselineParsed = JSON.parse(baselineRaw);
        parsedArgs["baseline_receipt"] = baselineParsed;
      } catch (error) {
        io.stderr(
          `Error reading/parsing baseline JSON: ${error instanceof Error ? error.message : String(error)}\n`,
        );
        return 2;
      }
    }

    try {
      const receipt = await runTool(toolName, parsedArgs, {
        fetchImpl: io.fetchImpl,
        timeoutMs: io.timeoutMs,
        retryBaseDelayMs: io.retryBaseDelayMs,
      });
      io.stdout(`${JSON.stringify(receipt, null, pretty ? 2 : 0)}\n`);
      return receipt.status === "pass" ? 0 : 1;
    } catch (error) {
      if (error instanceof PkgGuardError) {
        io.stderr(`Error [${error.code}]: ${error.message}\n`);
        return 2;
      }
      io.stderr(`Unexpected error: ${error instanceof Error ? error.message : String(error)}\n`);
      return 2;
    }
  }

  if (command === "mcp-stdio") {
    return runMcpStdio(io);
  }

  io.stderr(`Error: unknown command '${command}'. Run 'pkgguard --help' for usage.\n`);
  return 2;
}

export async function processMcpStdioLines(
  lines: AsyncIterable<string> | Iterable<string>,
  writeLine: (line: string) => void,
  fetchImpl?: FetchLike,
): Promise<void> {
  for await (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      writeLine(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: line is not valid JSON" },
        }),
      );
      continue;
    }

    const response = await handleMcpRequest(parsed, { fetchImpl });
    if (response !== null) {
      writeLine(JSON.stringify(response));
    }
  }
}

async function runMcpStdio(io: CliIo): Promise<number> {
  const decoder = new TextDecoder();
  let buffer = "";

  async function* readLines(): AsyncGenerator<string> {
    const reader = Bun.stdin.stream().getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        buffer += decoder.decode(value, { stream: true });
        let newlineIdx = buffer.indexOf("\n");
        while (newlineIdx !== -1) {
          yield buffer.slice(0, newlineIdx);
          buffer = buffer.slice(newlineIdx + 1);
          newlineIdx = buffer.indexOf("\n");
        }
      }
    } finally {
      reader.releaseLock();
    }
    if (buffer.trim()) {
      yield buffer;
    }
  }

  await processMcpStdioLines(
    readLines(),
    (line) => io.stdout(`${line}\n`),
    io.fetchImpl,
  );
  return 0;
}

if (import.meta.main) {
  const code = await runCli(process.argv.slice(2), {
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
    readFile: (path) => Bun.file(path).text(),
  });
  process.exit(code);
}
