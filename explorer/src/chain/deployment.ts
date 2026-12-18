import type { Address } from "viem";
import type { DeploymentRecord } from "./types.js";

/**
 * The current deployment, for `chainId`. Tries the dev-only endpoint first
 * (always current, survives a redeploy) and falls back to `.env.local`, for a
 * `vite preview` build or a real network.
 */
export async function fetchDeployment(chainId: number): Promise<DeploymentRecord> {
  try {
    const response = await fetch(`/__dev/deployment?chainId=${chainId}`);
    if (response.ok) return (await response.json()) as DeploymentRecord;
  } catch {
    // Dev endpoint unreachable: not running under `vite dev`.
  }

  const env = import.meta.env as unknown as Record<string, string | undefined>;
  const required = {
    VITE_ENTRY_POINT: "entryPoint",
    VITE_ACCOUNT_FACTORY: "accountFactory",
    VITE_TRUST_REGISTRY: "trustAnchorRegistry",
  } as const;

  const missing = Object.keys(required).filter((key) => !env[key]);
  if (missing.length > 0) {
    throw new Error(
      `No deployment record for chain ${chainId}.\n\n` +
        `The dev endpoint at /__dev/deployment was unreachable (this app is ` +
        `not running under \`vite dev\`, or blockchain/deployments/${chainId}.json ` +
        `does not exist yet — run \`npm run deploy:local\` or \`npm run dev:stack\`), ` +
        `and these fallback addresses are unset in .env.local: ${missing.join(", ")}.\n\n` +
        `Copy explorer/.env.example to explorer/.env.local and fill them in, ` +
        `or bring up the dev stack so the endpoint answers.`,
    );
  }

  return {
    chainId,
    entryPoint: env.VITE_ENTRY_POINT as Address,
    accountFactory: env.VITE_ACCOUNT_FACTORY as Address,
    trustAnchorRegistry: env.VITE_TRUST_REGISTRY as Address,
    zkVerifier: "0x0000000000000000000000000000000000000000",
    zkVerifierIsMock: false,
  };
}
