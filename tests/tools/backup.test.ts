import { describe, it, expect, vi } from "vitest";
import { makeBackupList } from "../../src/tools/backup.js";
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
