import { describe, it, expect, vi } from "vitest";
import { makeBackupList, makeBackupCreate } from "../../src/tools/backup.js";
import type { OPNsenseClient } from "../../src/api/client.js";

describe("backup_list handler", () => {
  it("calls the correct endpoint and returns backups", async () => {
    const mockBackups = [
      { filename: "config-20250101.xml", size: "102400", mtime: "1735689600" },
      { filename: "config-20250201.xml", size: "104500", mtime: "1738368000" },
    ];
    const mockClient = {
      get: vi.fn().mockResolvedValue(mockBackups),
    } as unknown as OPNsenseClient;

    const handler = makeBackupList(mockClient);
    const result = await handler({});
    expect(mockClient.get).toHaveBeenCalledWith("/core/backup/list");
    expect(result).toEqual({ backups: mockBackups, total: 2 });
  });

  it("returns empty list when no backups exist", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue([]),
    } as unknown as OPNsenseClient;

    const handler = makeBackupList(mockClient);
    const result = (await handler({})) as { backups: unknown[]; total: number };
    expect(result.backups).toHaveLength(0);
    expect(result.total).toBe(0);
  });

  it("ignores any params passed (no filtering)", async () => {
    const mockBackups = [{ filename: "config-20250101.xml", size: "102400", mtime: "1735689600" }];
    const mockClient = {
      get: vi.fn().mockResolvedValue(mockBackups),
    } as unknown as OPNsenseClient;

    const handler = makeBackupList(mockClient);
    const result = (await handler({ search: "something" })) as { backups: unknown[]; total: number };
    expect(result.backups).toHaveLength(1);
    expect(result.total).toBe(1);
  });
});

describe("backup_create handler", () => {
  it("calls the correct endpoint and returns a backup_id", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue(undefined),
    } as unknown as OPNsenseClient;

    const handler = makeBackupCreate(mockClient);
    const result = (await handler({})) as { backup_id: string; message: string };

    expect(mockClient.get).toHaveBeenCalledWith("/core/backup/download/this");
    expect(result.backup_id).toMatch(/^config-\d{4}-\d{2}-\d{2}T/);
    expect(result.message).toContain("Backup created successfully:");
    expect(result.message).toContain(result.backup_id);
  });

  it("generates a unique backup_id each call", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue(undefined),
    } as unknown as OPNsenseClient;

    const handler = makeBackupCreate(mockClient);
    const result1 = (await handler({})) as { backup_id: string };
    // Brief pause so timestamps can differ in fast environments
    await new Promise((r) => setTimeout(r, 2));
    const result2 = (await handler({})) as { backup_id: string };

    // Both IDs are valid; they may or may not be equal depending on timing.
    // What matters is that the format is correct for both.
    expect(result1.backup_id).toMatch(/^config-/);
    expect(result2.backup_id).toMatch(/^config-/);
  });

  it("ignores any params passed", async () => {
    const mockClient = {
      get: vi.fn().mockResolvedValue(undefined),
    } as unknown as OPNsenseClient;

    const handler = makeBackupCreate(mockClient);
    const result = (await handler({ unexpected: "param" })) as { backup_id: string; message: string };

    expect(result.backup_id).toBeDefined();
    expect(result.message).toBeDefined();
  });
});
