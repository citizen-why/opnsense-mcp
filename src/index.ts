// src/index.ts
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadConfig } from "./config.js";
import { getKeychainCredentials } from "./security/keychain.js";
import { OPNsenseClient } from "./api/client.js";
import { AuditLogger } from "./security/audit.js";
import { DenyList } from "./security/deny-list.js";
import { classifyAndExecute } from "./security/classify.js";
import { buildTools, getToolSchemas } from "./tools/index.js";
import { schemas, type ToolName } from "./security/validate.js";
import type { RuleFetcher } from "./security/deny-list.js";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));

async function main() {
  const config = loadConfig();
  const creds = getKeychainCredentials();
  const client = new OPNsenseClient(config, creds.apiKey, creds.apiSecret);

  const audit = new AuditLogger(config.audit_log_path);
  const denyListPath = resolve(__dirname, "..", "config", "deny-list.json");
  const denyList = DenyList.fromFile(denyListPath, config);
  const tools = buildTools(client);

  const createBackup = async (): Promise<string> => {
    const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
    const backupId = `config-${timestamp}`;
    await client.get("/core/backup/download/this");
    return backupId;
  };

  // Fetches the current state of a firewall rule so the deny-list can inspect
  // properties (interface, destination) that may not be present in the call params.
  // The OPNsense API wraps the rule in { rule: { ... } }, so we unwrap it here.
  const ruleFetcher: RuleFetcher = async (uuid: string) => {
    const resp = await client.get<{ rule: { interface: string; destination_net: string; destination_port: string; source_net: string } }>(
      `/firewall/filter/getRule/${encodeURIComponent(uuid)}`
    );
    return resp.rule;
  };

  const server = new McpServer({ name: "opnsense-mcp", version: "0.1.0" });

  for (const schema of getToolSchemas()) {
    const tool = tools.get(schema.name);
    if (!tool) continue;
    const zodSchema = schemas[schema.name as ToolName];

    server.tool(
      schema.name,
      schema.description,
      schema.inputSchema as Record<string, unknown>,
      async (params: Record<string, unknown>) => {
        const parsed = zodSchema.parse(params);
        const result = await classifyAndExecute(tool, parsed as Record<string, unknown>, audit, denyList, createBackup, ruleFetcher);
        return { content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }] };
      },
    );
  }

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error("Fatal:", error.message);
  process.exit(1);
});
