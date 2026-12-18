import { defineChain, type Address, type Chain } from "viem";
import { sepolia } from "viem/chains";

/**
 * Where the app is pointed. `npm run dev:stack` writes `.env.local`; otherwise
 * copy `.env.example`. Validated in one place so a missing value gets a clear message.
 */

export interface AppConfig {
  chain: Chain;
  rpcUrl: string;
  /** ERC-4337 bundler JSON-RPC. Voltaire locally, Pimlico or similar on a testnet. */
  bundlerUrl: string;
  accountFactory: Address;
  trustRegistry: Address;
  /** Optional `ZkEudiPaymaster`; unset means the account pays its own gas. */
  paymaster?: Address;
  /** Optional. Credential type to ask for; defaults to the EUDI PID. */
  vct?: string;
}

const REQUIRED = {
  VITE_CHAIN_ID: "chain id of the network you deployed to (31337 locally)",
  VITE_RPC_URL: "JSON-RPC endpoint for that chain",
  VITE_BUNDLER_URL: "ERC-4337 bundler endpoint",
  VITE_ACCOUNT_FACTORY: "ZkEudiAccountFactory address",
  VITE_TRUST_REGISTRY: "TrustAnchorRegistry address",
} as const;

/** Chain 31337 has no viem definition, so describe the local node directly. */
function chainFor(chainId: number, rpcUrl: string): Chain {
  if (chainId === sepolia.id) return sepolia;

  return defineChain({
    id: chainId,
    name: chainId === 31337 ? "Hardhat" : `Chain ${chainId}`,
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
}

let cached: AppConfig | undefined;

export function loadConfig(): AppConfig {
  if (cached) return cached;

  const env = import.meta.env as unknown as Record<string, string | undefined>;

  const missing = Object.entries(REQUIRED)
    .filter(([key]) => !env[key])
    .map(([key, what]) => `  ${key.padEnd(24)} ${what}`);

  if (missing.length > 0) {
    throw new Error(
      `The frontend is not configured. ${missing.length} value(s) missing from ` +
        `frontend/.env.local:\n\n${missing.join("\n")}\n\n` +
        `Run \`npm run dev:stack\` from the repository root to bring up a local ` +
        `chain, bundler and frontend with this file written for you, or copy ` +
        `frontend/.env.example and fill it in by hand.`,
    );
  }

  const chainId = Number(env.VITE_CHAIN_ID);
  if (!Number.isInteger(chainId) || chainId <= 0) {
    throw new Error(`VITE_CHAIN_ID is "${env.VITE_CHAIN_ID}", which is not a chain id`);
  }

  const rpcUrl = env.VITE_RPC_URL!;

  cached = {
    chain: chainFor(chainId, rpcUrl),
    rpcUrl,
    bundlerUrl: env.VITE_BUNDLER_URL!,
    accountFactory: env.VITE_ACCOUNT_FACTORY as Address,
    trustRegistry: env.VITE_TRUST_REGISTRY as Address,
    paymaster: (env.VITE_PAYMASTER as Address) || undefined,
    vct: env.VITE_VCT || undefined,
  };
  return cached;
}
