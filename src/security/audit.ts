import { appendFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

export interface AuditEntry {
  tool: string;
  classification: string;
  params: Record<string, unknown>;
  denyListCheck?: string;
  denyListRuleId?: string;
  backupId?: string;
  result: string;
  error?: string;
  duration_ms: number;
}

export class AuditLogger {
  private logPath: string;
  private initialized = false;

  constructor(logPath: string) {
    this.logPath = logPath;
  }

  log(entry: AuditEntry): void {
    if (!this.initialized) {
      mkdirSync(dirname(this.logPath), { recursive: true });
      this.initialized = true;
    }

    const record = {
      ts: new Date().toISOString(),
      ...entry,
    };

    appendFileSync(this.logPath, JSON.stringify(record) + "\n", "utf-8");
  }
}
