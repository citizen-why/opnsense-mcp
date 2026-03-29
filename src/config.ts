import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";

const __dirname = dirname(fileURLToPath(import.meta.url));

const ConfigSchema = z.object({
  opnsense_host: z.string().url(),
  management_interface: z.string(),
  management_subnet: z.string(),
  opnsense_ip: z.string(),
  api_port: z.number().int().positive(),
  workstation_subnet: z.string(),
  ca_cert_path: z.string(),
  audit_log_path: z.string(),
  backup_path: z.string(),
  api_timeout_ms: z.number().int().positive(),
  max_pagination_rows: z.number().int().positive(),
});

export type AppConfig = z.infer<typeof ConfigSchema>;

function resolveTilde(filepath: string): string {
  if (filepath.startsWith("~/")) {
    return resolve(process.env.HOME!, filepath.slice(2));
  }
  return filepath;
}

export function loadConfig(configPath?: string): AppConfig {
  const path = configPath ?? resolve(__dirname, "..", "config", "default.json");
  const raw = JSON.parse(readFileSync(path, "utf-8"));
  const config = ConfigSchema.parse(raw);
  return {
    ...config,
    ca_cert_path: resolveTilde(config.ca_cert_path),
    audit_log_path: resolveTilde(config.audit_log_path),
    backup_path: resolveTilde(config.backup_path),
  };
}
