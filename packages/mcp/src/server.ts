#!/usr/bin/env node
/**
 * Local MCP server exposing the Supabase scanner as a tool.
 *
 * Design (deliberate): the API key is read from this server's SUPABASE_SCAN_KEY
 * environment variable, not passed as a tool argument, so the key never flows
 * through an agent's context. Findings are returned without raw cell values.
 * Run over stdio only; do not host this.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { scanProject, type FetchLike } from "@supabase-scanner/core";
import { summarize } from "./summarize.js";

const KEY_ENV = "SUPABASE_SCAN_KEY";

const server = new McpServer({
  name: "supabase-scanner",
  version: "0.0.0",
});

server.registerTool(
  "scan_supabase",
  {
    title: "Scan a Supabase project",
    description:
      "Security-scan a Supabase project you own or are authorized to test: " +
      "key analysis, table enumeration, and RLS/row-exposure checks. The API " +
      `key is read from this server's ${KEY_ENV} environment variable, not ` +
      "passed here. Findings never include raw cell values.",
    inputSchema: {
      url: z
        .string()
        .describe("Supabase project URL, e.g. https://xxxx.supabase.co"),
    },
  },
  async ({ url }) => {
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
      url,
      token,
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
