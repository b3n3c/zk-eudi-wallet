import fs from "node:fs";
import path from "node:path";

export const DEPLOYMENTS_DIR = "./deployments";

export function deploymentPath(chainId: bigint | number): string {
  return path.join(DEPLOYMENTS_DIR, `${chainId}.json`);
}

/** The record `deploy.ts` wrote for this chain. Throws if there is none. */
export function readDeployment(chainId: bigint | number): Record<string, any> {
  const recordPath = deploymentPath(chainId);
  if (!fs.existsSync(recordPath)) {
    throw new Error(`no deployment record at ${recordPath} — deploy first`);
  }
  return JSON.parse(fs.readFileSync(recordPath, "utf8"));
}
