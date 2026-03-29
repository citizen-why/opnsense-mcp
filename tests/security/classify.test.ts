import { describe, it, expect, vi, beforeEach } from "vitest";
import { type ToolDefinition, classifyAndExecute } from "../../src/security/classify.js";
import { AuditLogger } from "../../src/security/audit.js";
import { DenyList } from "../../src/security/deny-list.js";

const mockAudit = { log: vi.fn() } as unknown as AuditLogger;
const mockDenyList = { check: vi.fn().mockResolvedValue({ denied: false }) } as unknown as DenyList;
const mockBackupFn = vi.fn().mockResolvedValue("backup-123");

describe("classifyAndExecute", () => {
  beforeEach(() => { vi.clearAllMocks(); });

  it("executes read tools directly and logs", async () => {
    const handler = vi.fn().mockResolvedValue({ rules: [] });
    const tool: ToolDefinition = { name: "firewall_list_rules", classification: "read", handler };

    const result = await classifyAndExecute(tool, { interface: "LAN" }, mockAudit, mockDenyList, mockBackupFn);

    expect(handler).toHaveBeenCalledWith({ interface: "LAN" });
    expect(result).toEqual({ rules: [] });
    expect(mockAudit.log).toHaveBeenCalledWith(expect.objectContaining({ tool: "firewall_list_rules", classification: "read", result: "success" }));
    expect(mockBackupFn).not.toHaveBeenCalled();
  });

  it("creates backup before write-safe operations", async () => {
    const handler = vi.fn().mockResolvedValue({ uuid: "new-rule" });
    const tool: ToolDefinition = { name: "firewall_add_rule", classification: "write-safe", handler };

    await classifyAndExecute(tool, { interface: "DMZ", action: "pass" }, mockAudit, mockDenyList, mockBackupFn);

    expect(mockBackupFn).toHaveBeenCalled();
    expect(handler).toHaveBeenCalled();
    expect(mockAudit.log).toHaveBeenCalledWith(expect.objectContaining({ backupId: "backup-123", classification: "write-safe" }));
  });

  it("hard-stops write-safe if backup fails", async () => {
    mockBackupFn.mockRejectedValueOnce(new Error("backup failed"));
    const handler = vi.fn();
    const tool: ToolDefinition = { name: "firewall_add_rule", classification: "write-safe", handler };

    await expect(classifyAndExecute(tool, {}, mockAudit, mockDenyList, mockBackupFn)).rejects.toThrow(/backup failed/i);
    expect(handler).not.toHaveBeenCalled();
  });

  it("blocks write-destructive when deny-list denies", async () => {
    (mockDenyList.check as ReturnType<typeof vi.fn>).mockResolvedValueOnce({
      denied: true, ruleId: "protect-wan", description: "Cannot modify WAN",
    });
    const handler = vi.fn();
    const tool: ToolDefinition = { name: "firewall_delete_rule", classification: "write-destructive", handler };

    const result = await classifyAndExecute(tool, { uuid: "abc", confirm: true }, mockAudit, mockDenyList, mockBackupFn);

    expect(handler).not.toHaveBeenCalled();
    expect(result).toEqual(expect.objectContaining({ denied: true, ruleId: "protect-wan" }));
  });

  it("returns dry-run preview for write-destructive without confirm", async () => {
    const handler = vi.fn().mockResolvedValue({ uuid: "abc", action: "pass" });
    const tool: ToolDefinition = {
      name: "firewall_delete_rule",
      classification: "write-destructive",
      handler,
      dryRunHandler: vi.fn().mockResolvedValue({ preview: "Will delete rule: pass traffic on LAN", currentState: { uuid: "abc", action: "pass" } }),
    };

    const result = await classifyAndExecute(tool, { uuid: "abc" }, mockAudit, mockDenyList, mockBackupFn);

    expect(tool.dryRunHandler).toHaveBeenCalled();
    expect(handler).not.toHaveBeenCalled();
    expect(mockBackupFn).not.toHaveBeenCalled();
    expect(result).toEqual(expect.objectContaining({ preview: expect.any(String) }));
  });

  it("executes write-destructive with confirm after backup", async () => {
    const handler = vi.fn().mockResolvedValue({ deleted: true });
    const tool: ToolDefinition = { name: "firewall_delete_rule", classification: "write-destructive", handler, dryRunHandler: vi.fn() };

    const result = await classifyAndExecute(tool, { uuid: "abc", confirm: true }, mockAudit, mockDenyList, mockBackupFn);

    expect(mockBackupFn).toHaveBeenCalled();
    expect(handler).toHaveBeenCalledWith({ uuid: "abc", confirm: true });
    expect(tool.dryRunHandler).not.toHaveBeenCalled();
    expect(result).toEqual({ deleted: true });
  });

  it("logs errors on failure", async () => {
    const handler = vi.fn().mockRejectedValue(new Error("API timeout"));
    const tool: ToolDefinition = { name: "firewall_list_rules", classification: "read", handler };

    await expect(classifyAndExecute(tool, {}, mockAudit, mockDenyList, mockBackupFn)).rejects.toThrow("API timeout");
    expect(mockAudit.log).toHaveBeenCalledWith(expect.objectContaining({ result: "error", error: "API timeout" }));
  });
});
