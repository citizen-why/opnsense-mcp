import type { OPNsenseClient } from "../api/client.js";
import type { BackupItem } from "../api/types.js";

export function makeBackupList(client: OPNsenseClient) {
  return async (_params: Record<string, unknown>) => {
    const backups = await client.get<BackupItem[]>("/core/backup/list");
    return { backups, total: backups.length };
  };
}
