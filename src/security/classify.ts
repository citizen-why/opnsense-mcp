import type { AuditLogger } from "./audit.js";
import type { DenyList, RuleFetcher } from "./deny-list.js";

export type Classification = "read" | "analyze" | "write-safe" | "write-destructive";

export interface ToolDefinition {
  name: string;
  classification: Classification;
  handler: (params: Record<string, unknown>) => Promise<unknown>;
  dryRunHandler?: (params: Record<string, unknown>) => Promise<unknown>;
}

export async function classifyAndExecute(
  tool: ToolDefinition,
  params: Record<string, unknown>,
  audit: AuditLogger,
  denyList: DenyList,
  createBackup: () => Promise<string>,
  ruleFetcher?: RuleFetcher,
): Promise<unknown> {
  const start = Date.now();

  // Check deny-list for write operations.
  // "analyze" is intentionally treated the same as "read": both are side-effect-free.
  if (tool.classification === "write-safe" || tool.classification === "write-destructive") {
    const denyCheck = await denyList.check(tool.name, params, ruleFetcher);
    if (denyCheck.denied) {
      audit.log({
        tool: tool.name, classification: tool.classification, params,
        denyListCheck: "denied", denyListRuleId: denyCheck.ruleId,
        result: "denied", duration_ms: Date.now() - start,
      });
      return {
        denied: true, ruleId: denyCheck.ruleId, description: denyCheck.description,
        message: `Operation blocked by lockout protection rule: ${denyCheck.ruleId} — ${denyCheck.description}`,
      };
    }
  }

  // Write-destructive: dry-run if no confirm
  if (tool.classification === "write-destructive" && !params.confirm) {
    try {
      const preview = tool.dryRunHandler
        ? await tool.dryRunHandler(params)
        : { message: "No dry-run handler available. Pass confirm: true to execute." };
      audit.log({
        tool: tool.name, classification: tool.classification, params,
        denyListCheck: "pass", result: "dry-run", duration_ms: Date.now() - start,
      });
      return preview;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      audit.log({
        tool: tool.name, classification: tool.classification, params,
        result: "error", error: message, duration_ms: Date.now() - start,
      });
      throw error;
    }
  }

  // Backup for write operations
  let backupId: string | undefined;
  if (tool.classification === "write-safe" || tool.classification === "write-destructive") {
    if (tool.name !== "backup_create") {
      try {
        backupId = await createBackup();
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        audit.log({
          tool: tool.name, classification: tool.classification, params,
          result: "error", error: `Backup failed — operation aborted: ${message}`,
          duration_ms: Date.now() - start,
        });
        throw new Error(`Backup failed — operation aborted. ${message}`);
      }
    }
  }

  // Execute the tool
  try {
    const result = await tool.handler(params);
    audit.log({
      tool: tool.name, classification: tool.classification, params,
      denyListCheck: tool.classification.startsWith("write") ? "pass" : undefined,
      backupId, result: "success", duration_ms: Date.now() - start,
    });
    return result;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    audit.log({
      tool: tool.name, classification: tool.classification, params,
      backupId, result: "error", error: message, duration_ms: Date.now() - start,
    });
    throw error;
  }
}
