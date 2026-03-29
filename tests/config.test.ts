import { describe, it, expect } from "vitest";
import { loadConfig, type AppConfig } from "../src/config.js";

describe("loadConfig", () => {
  it("loads config from config/default.json", () => {
    const config = loadConfig();
    expect(config.opnsense_host).toBe("https://10.0.0.1");
    expect(config.api_timeout_ms).toBe(30000);
    expect(config.max_pagination_rows).toBe(1000);
  });

  it("resolves ~ in paths to HOME directory", () => {
    const config = loadConfig();
    const home = process.env.HOME!;
    expect(config.ca_cert_path).toBe(`${home}/.local/share/opnsense-mcp/ca.pem`);
    expect(config.audit_log_path).toBe(`${home}/.local/share/opnsense-mcp/audit.jsonl`);
    expect(config.backup_path).toBe(`${home}/.local/share/opnsense-mcp/backups`);
  });

  it("validates config shape with Zod", () => {
    const config = loadConfig();
    expect(typeof config.management_interface).toBe("string");
    expect(typeof config.api_port).toBe("number");
  });
});
