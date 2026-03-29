import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { AuditLogger, type AuditEntry } from "../../src/security/audit.js";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

describe("AuditLogger", () => {
  let tmpDir: string;
  let logPath: string;
  let logger: AuditLogger;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "audit-test-"));
    logPath = join(tmpDir, "audit.jsonl");
    logger = new AuditLogger(logPath);
  });

  afterEach(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("creates the log file and parent directories on first write", () => {
    const nestedPath = join(tmpDir, "nested", "dir", "audit.jsonl");
    const nestedLogger = new AuditLogger(nestedPath);

    nestedLogger.log({
      tool: "firewall_list_rules",
      classification: "read",
      params: {},
      result: "success",
      duration_ms: 100,
    });

    const content = readFileSync(nestedPath, "utf-8").trim();
    const entry = JSON.parse(content);
    expect(entry.tool).toBe("firewall_list_rules");
    expect(entry.ts).toBeDefined();
  });

  it("appends entries as JSONL (one JSON object per line)", () => {
    logger.log({
      tool: "firewall_list_rules",
      classification: "read",
      params: { interface: "LAN" },
      result: "success",
      duration_ms: 50,
    });

    logger.log({
      tool: "backup_list",
      classification: "read",
      params: {},
      result: "success",
      duration_ms: 30,
    });

    const lines = readFileSync(logPath, "utf-8").trim().split("\n");
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[0]).tool).toBe("firewall_list_rules");
    expect(JSON.parse(lines[1]).tool).toBe("backup_list");
  });

  it("includes deny-list check result when provided", () => {
    logger.log({
      tool: "firewall_delete_rule",
      classification: "write-destructive",
      params: { uuid: "abc-123" },
      denyListCheck: "denied",
      denyListRuleId: "protect-wan-interface",
      result: "denied",
      duration_ms: 2,
    });

    const entry = JSON.parse(readFileSync(logPath, "utf-8").trim());
    expect(entry.denyListCheck).toBe("denied");
    expect(entry.denyListRuleId).toBe("protect-wan-interface");
  });

  it("includes backup ID when provided", () => {
    logger.log({
      tool: "firewall_add_rule",
      classification: "write-safe",
      params: { interface: "DMZ" },
      backupId: "config-20260329-143201",
      result: "success",
      duration_ms: 342,
    });

    const entry = JSON.parse(readFileSync(logPath, "utf-8").trim());
    expect(entry.backupId).toBe("config-20260329-143201");
  });
});
