// Start the native Windows build with the same workspace and port as the local Compose configuration.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const root = fileURLToPath(new URL("../", import.meta.url));
process.chdir(root);
if (existsSync(".env")) process.loadEnvFile(".env");

const env = process.env;
env.CIPHERSIGHT_WORKSPACE_ROOTS ??= env.CIPHERSIGHT_REPOS_DIR || ".";
if (env.CIPHERSIGHT_HOST_CREDENTIALS_FILE) {
  env.CIPHERSIGHT_REMOTE_CREDENTIALS_FILE ??= env.CIPHERSIGHT_HOST_CREDENTIALS_FILE;
}
const addr = env.CIPHERSIGHT_ADDR || `127.0.0.1:${env.CIPHERSIGHT_HOST_PORT || "8080"}`;
const child = spawn(join(root, "bin", "ciphersight.exe"), ["serve", "--addr", addr, ...process.argv.slice(2)], {
  stdio: "inherit",
  windowsHide: true,
});
child.on("error", error => { console.error(error.message); process.exitCode = 1; });
child.on("exit", code => { process.exitCode = code ?? 1; });
