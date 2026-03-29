import { execSync } from "node:child_process";

export interface KeychainCredentials {
  apiKey: string;
  apiSecret: string;
}

function readKeychainItem(account: string): string {
  try {
    const result = execSync(
      `security find-generic-password -s opnsense-mcp -a ${account} -w`,
      { stdio: ["pipe", "pipe", "pipe"] }
    );
    return result.toString().trim();
  } catch {
    throw new Error(
      `Keychain credential not found for account "${account}". ` +
      `Run: security add-generic-password -s opnsense-mcp -a ${account} -w "YOUR_VALUE"\n` +
      `See docs/setup.md for full instructions.`
    );
  }
}

export function getKeychainCredentials(): KeychainCredentials {
  return {
    apiKey: readKeychainItem("api-key"),
    apiSecret: readKeychainItem("api-secret"),
  };
}
