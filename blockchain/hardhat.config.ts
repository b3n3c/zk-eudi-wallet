import hardhatToolboxMochaEthersPlugin from "@nomicfoundation/hardhat-toolbox-mocha-ethers";
import { configVariable, defineConfig } from "hardhat/config";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * The node URL `dev-stack.mjs` last resolved, so `--network localhost` works from
 * any terminal. Falls back to 127.0.0.1 when missing.
 */
function cachedNodeUrl(): string | undefined {
  try {
    const cachePath = path.join(
      path.dirname(fileURLToPath(import.meta.url)),
      ".dev-stack-node-url",
    );
    return fs.readFileSync(cachePath, "utf8").trim() || undefined;
  } catch {
    return undefined;
  }
}

// The Noir-generated HonkVerifier and the ERC-4337 EntryPoint are both close
// to the 24 KiB EIP-170 limit unoptimised, so the optimizer is always on.
const solidity = {
  version: "0.8.28",
  settings: {
    optimizer: {
      enabled: true,
      runs: 200,
    },
  },
};

export default defineConfig({
  plugins: [hardhatToolboxMochaEthersPlugin],
  solidity: {
    profiles: {
      default: solidity,
      production: solidity,
    },
  },
  networks: {
    hardhatMainnet: {
      type: "edr-simulated",
      chainType: "l1",
    },
    hardhatOp: {
      type: "edr-simulated",
      chainType: "op",
    },
    // A local node you started yourself: `anvil --host 0.0.0.0 --port 8545
    // --chain-id 31337`, or `hardhat node`.
    localhost: {
      type: "http",
      chainType: "l1",
      url: process.env.LOCAL_RPC_URL ?? cachedNodeUrl() ?? "http://127.0.0.1:8545",
    },
    sepolia: {
      type: "http",
      chainType: "l1",
      url: configVariable("SEPOLIA_RPC_URL"),
      accounts: [configVariable("SEPOLIA_PRIVATE_KEY")],
    },
  },
});
