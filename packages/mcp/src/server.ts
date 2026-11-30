#!/usr/bin/env node
/**
 * Local MCP server exposing the Supabase scanner as a tool.
 *
 * Design (deliberate): the API key is read from this server's SUPABASE_SCAN_KEY
 * environment variable, not passed as a tool argument, so the key never flows
 * through an agent's context. The project URL comes from SUPABASE_SCAN_URL for
 * the same reason: the agent cannot point the key at another host. Findings are
 * returned without raw cell values.
 * Run over stdio only; do not host this.
 */

import { createRequire } from "node:module";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { scanProject, type FetchLike } from "@supabase-scan/core";
import { summarize } from "./summarize.js";
import { resolveTarget, URL_ENV } from "./target.js";

const KEY_ENV = "SUPABASE_SCAN_KEY";

// package.json sits one level up from both src/ and dist/.
const { version } = createRequire(import.meta.url)("../package.json") as {
  version: string;
};

const server = new McpServer({
  name: "supabase-security-scanner",
  version,
});

server.registerTool(
  "scan_supabase",
  {
    title: "Scan a Supabase project",
    description:
      "Security-scan a Supabase project you own or are authorized to test: " +
      "key analysis, table enumeration, and RLS/row-exposure checks. The " +
      `project and API key are set by this server's ${URL_ENV} and ${KEY_ENV} ` +
      "environment variables, not passed here. Findings never include raw " +
      "cell values.",
    inputSchema: {
      url: z
        .string()
        .optional()
        .describe(`Optional. Must match ${URL_ENV}; any other host is refused.`),
      tables: z
        .array(z.string().max(63))
        .max(200)
        .optional()
        .describe("Table names to check besides the ones the scan finds."),
    },
  },
  async ({ url, tables }) => {
    const target = resolveTarget(process.env[URL_ENV], url);
    if ("error" in target) {
      return {
        isError: true,
        content: [{ type: "text" as const, text: target.error }],
      };
    }
    const token = process.env[KEY_ENV]?.trim();
    if (!token) {
      return {
        isError: true,
        content: [
          {
            type: "text" as const,
            text: `No API key configured. Set ${KEY_ENV} in this MCP server's environment.`,
          },
        ],
      };
    }

    const report = await scanProject({
      url: target.url,
      token,
      tables,
      fetch: globalThis.fetch as unknown as FetchLike,
      includeSamples: false,
    });

    return {
      content: [
        { type: "text" as const, text: summarize(report) },
        { type: "text" as const, text: JSON.stringify(report) },
      ],
    };
  },
);

await server.connect(new StdioServerTransport());
