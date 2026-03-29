import { describe, it, expect, vi } from "vitest";
import { getKeychainCredentials } from "../../src/security/keychain.js";
import { execSync } from "node:child_process";

vi.mock("node:child_process", () => ({
  execSync: vi.fn(),
}));

const mockExecSync = vi.mocked(execSync);

describe("getKeychainCredentials", () => {
  it("retrieves api-key and api-secret from Keychain", () => {
    mockExecSync
      .mockReturnValueOnce(Buffer.from("test-api-key\n"))
      .mockReturnValueOnce(Buffer.from("test-api-secret\n"));

    const creds = getKeychainCredentials();

    expect(creds).toEqual({
      apiKey: "test-api-key",
      apiSecret: "test-api-secret",
    });

    expect(mockExecSync).toHaveBeenCalledWith(
      'security find-generic-password -s opnsense-mcp -a api-key -w',
      { stdio: ["pipe", "pipe", "pipe"] }
    );
    expect(mockExecSync).toHaveBeenCalledWith(
      'security find-generic-password -s opnsense-mcp -a api-secret -w',
      { stdio: ["pipe", "pipe", "pipe"] }
    );
  });

  it("throws with helpful message when Keychain lookup fails", () => {
    mockExecSync.mockImplementation(() => {
      throw new Error("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.");
    });

    expect(() => getKeychainCredentials()).toThrow(/Keychain credential not found/);
  });

  it("trims whitespace from retrieved values", () => {
    mockExecSync
      .mockReturnValueOnce(Buffer.from("  key-with-spaces  \n"))
      .mockReturnValueOnce(Buffer.from("  secret-with-spaces  \n"));

    const creds = getKeychainCredentials();
    expect(creds.apiKey).toBe("key-with-spaces");
    expect(creds.apiSecret).toBe("secret-with-spaces");
  });
});
