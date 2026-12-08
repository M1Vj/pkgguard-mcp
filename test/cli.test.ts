import { describe, expect, test } from "bun:test";
import path from "node:path";
import { processMcpStdioLines, runCli } from "../apps/cli/src/cli.ts";
import { verifyReceiptHash, type PkgGuardReceiptV1 } from "../packages/core/src/index.ts";
import { createMockUpstreamFetch } from "./fixtures/mockUpstream.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "..");

describe("PkgGuard CLI & stdio MCP Server", () => {
  test("returns exit code 0 on pass, 1 on fail, 2 on invalid input, and supports --baseline and openapi", async () => {
    const { fetchImpl } = createMockUpstreamFetch();
    const files: Record<string, string> = {};

    const makeIo = () => {
      let stdout = "";
      let stderr = "";
      return {
        io: {
          stdout: (t: string) => {
            stdout += t;
          },
          stderr: (t: string) => {
            stderr += t;
          },
          readFile: async (p: string) => {
            if (!(p in files)) throw new Error(`File not found: ${p}`);
            return files[p]!;
          },
          fetchImpl,
        },
        getStdout: () => stdout,
        getStderr: () => stderr,
      };
    };

    // 1. Fail -> exit code 1 (vulnerable lodash 4.17.11)
    const failRun = makeIo();
    const failCode = await runCli(
      [
        "audit",
        "package",
        "--json",
        JSON.stringify({ ecosystem: "npm", name: "lodash", version: "4.17.11" }),
      ],
      failRun.io,
    );
    expect(failCode).toBe(1);
    const failReceipt = JSON.parse(failRun.getStdout()) as PkgGuardReceiptV1;
    expect(failReceipt.status).toBe("fail");
    expect(await verifyReceiptHash(failReceipt)).toBe(true);
    files["baseline.json"] = failRun.getStdout();

    // 2. Pass with --baseline -> exit code 0 + resolved diff
    const passRun = makeIo();
    const passCode = await runCli(
      [
        "audit",
        "package",
        "--json",
        JSON.stringify({ ecosystem: "npm", name: "lodash", version: "4.17.21" }),
        "--baseline",
        "baseline.json",
      ],
      passRun.io,
    );
    expect(passCode).toBe(0);
    const passReceipt = JSON.parse(passRun.getStdout()) as PkgGuardReceiptV1;
    expect(passReceipt.status).toBe("pass");
    expect(passReceipt.diff_vs_baseline?.resolved).toEqual([
      "VULN:GHSA-jf85-cpcp-j695:npm:lodash",
      "VULN:GHSA-p6mc-m468-83gw:npm:lodash",
    ]);
    expect(await verifyReceiptHash(passReceipt)).toBe(true);

    // 3. Invalid input -> exit code 2
    const invalidRun = makeIo();
    const invalidCode = await runCli(
      ["audit", "package", "--json", JSON.stringify({ ecosystem: "invalid", name: "zod" })],
      invalidRun.io,
    );
    expect(invalidCode).toBe(2);
    expect(invalidRun.getStderr()).toContain("INVALID_INPUT");

    // 4. openapi command -> exit code 0 + valid OpenAPI 3.0.2 JSON
    const openapiRun = makeIo();
    const openapiCode = await runCli(
      ["openapi", "--origin", "https://api.pkgguard.example"],
      openapiRun.io,
    );
    expect(openapiCode).toBe(0);
    const spec = JSON.parse(openapiRun.getStdout()) as { openapi: string; servers: Array<{ url: string }> };
    expect(spec.openapi).toBe("3.0.2");
    expect(spec.servers[0]?.url).toBe("https://api.pkgguard.example");
  });

  test("processes newline-delimited JSON-RPC over stdio (including ID-less notifications and batch arrays)", async () => {
    const { fetchImpl } = createMockUpstreamFetch();
    const out: string[] = [];
    await processMcpStdioLines(
      [
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
        JSON.stringify([
          { jsonrpc: "2.0", id: 2, method: "ping" },
          { jsonrpc: "2.0", method: "notifications/initialized" },
          { jsonrpc: "2.0", id: 3, method: "tools/list" },
        ]),
      ],
      (line) => out.push(line),
      fetchImpl,
    );

    expect(out.length).toBe(2);
    expect(JSON.parse(out[0]!).id).toBe(1);
    const batch = JSON.parse(out[1]!) as Array<{ id: number; result?: { tools?: unknown[] } }>;
    expect(Array.isArray(batch)).toBe(true);
    expect(batch.map((item) => item.id)).toEqual([2, 3]);
    expect(batch[1]!.result?.tools?.length).toBe(4);
  });

  test("executes real CLI list-tools, openapi, and mcp-stdio subprocesses end-to-end", async () => {
    const listProc = Bun.spawn(["bun", "apps/cli/src/cli.ts", "list-tools"], {
      cwd: REPO_ROOT,
      stdout: "pipe",
      stderr: "pipe",
    });
    const [listStdout, listExit] = await Promise.all([
      new Response(listProc.stdout).text(),
      listProc.exited,
    ]);
    expect(listExit).toBe(0);
    const tools = JSON.parse(listStdout) as Array<{ name: string }>;
    expect(tools.map((t) => t.name)).toEqual([
      "audit_package",
      "audit_manifest_sbom",
      "check_osv_vulnerabilities",
      "compare_package_health",
    ]);

    const input =
      [
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      ].join("\n") + "\n";

    const mcpProc = Bun.spawn(["bun", "apps/cli/src/cli.ts", "mcp-stdio"], {
      cwd: REPO_ROOT,
      stdin: new TextEncoder().encode(input),
      stdout: "pipe",
      stderr: "pipe",
    });
    const [mcpStdout, mcpExit] = await Promise.all([
      new Response(mcpProc.stdout).text(),
      mcpProc.exited,
    ]);
    expect(mcpExit).toBe(0);
    const lines = mcpStdout.trim().split("\n").map((line) => JSON.parse(line));
    expect(lines.length).toBe(2);
    expect(lines[0].result.serverInfo.name).toBe("pkgguard-mcp");
    expect(lines[1].result.tools.length).toBe(4);
  });
});
