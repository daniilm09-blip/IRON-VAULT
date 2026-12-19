#!/usr/bin/env node
import { resolveBaseUrl, runStdioServer, SERVER_NAME, SERVER_VERSION } from "./server.js";

const args = process.argv.slice(2);

if (args.includes("--version") || args.includes("-v")) {
  process.stdout.write(SERVER_VERSION + "\n");
  process.exit(0);
}

if (args.includes("--help") || args.includes("-h")) {
  process.stdout.write(
    [
      SERVER_NAME + " " + SERVER_VERSION,
      "",
      "MCP stdio server for IntentSeal. Speaks JSON-RPC 2.0 over stdin/stdout;",
      "start it from an MCP client (Cursor, Claude Desktop, Windsurf, OpenAI Agents SDK).",
      "",
      "Environment:",
      "  INTENTSEAL_BASE_URL   IntentSeal node URL (default " + resolveBaseUrl() + ")",
      "",
      "Options:",
      "  -h, --help       Show this help",
      "  -v, --version    Print version",
      "",
    ].join("\n"),
  );
  process.exit(0);
}

runStdioServer().catch((err) => {
  console.error(SERVER_NAME + " failed to start:", err);
  process.exit(1);
});
