import {
  createPublicClient,
  http,
  parseAbi,
  type Address,
  type Hex,
} from "viem";
import { getBalance, getCode, readContract } from "viem/actions";

import type { AppConfig } from "../config.js";
import {
  captureForReplay,
  createAccount,
  deriveIdentity,
  obtainCredential,
  registerIssuer,
  transfer,
} from "../walletActions.js";
import { checkStatus } from "../statusList.js";
import { held, hold, release } from "../heldCredential.js";
import { forgetSession, recallSession, rememberSession } from "../session.js";
import { timed } from "../timing.js";
import type { WalletPorts } from "./ports.js";

/**
 * The production adapters for the wallet's ports: the browser, the node, the
 * holder's phone. All decisions live in `wallet.ts`.
 */

const factoryAbi = parseAbi([
  "function getAccountAddress(bytes32 salt) view returns (address)",
]);

const registryAbi = parseAbi([
  "function getIssuer(bytes32 qx, bytes32 qy) view returns (bytes32 caIdHash, uint64 notBefore, uint64 notAfter, bool isKnown)",
]);

export function browserPorts(config: AppConfig): WalletPorts {
  const client = createPublicClient({
    chain: config.chain,
    transport: http(config.rpcUrl),
  });

  // Issuer keys this registry has verified. Registration is permanent, so a
  // cached yes never goes stale; the set is per config.
  const knownIssuers = new Set<string>();

  return {
    // The steps timed here (timing.ts) are what the device benchmark reports;
    // `wallet` includes however long the holder takes to consent.
    credentials: {
      obtain: ({ nonce, interaction }) =>
        timed("wallet", () => obtainCredential(config, interaction.report, nonce)),
      checkStatus: (presentation) =>
        timed("status_list", () => checkStatus(presentation)),
      derive: ({ credential, passphrase, report }) =>
        timed("derive_identity", () => deriveIdentity(credential, passphrase, report)),
      captureForReplay: (presentation) => captureForReplay(presentation),
    },

    chain: {
      addressFor: (commitment) =>
        readContract(client, {
          abi: factoryAbi,
          address: config.accountFactory,
          functionName: "getAccountAddress",
          args: [commitment],
        }),

      balanceOf: async (address: Address) => {
        const [balance, code] = await Promise.all([
          getBalance(client, { address }),
          getCode(client, { address }),
        ]);
        return { balance, deployed: code !== undefined && code !== "0x" };
      },

      isIssuerKnown: (issuerQx: Hex, issuerQy: Hex) =>
        timed("issuer_check", async () => {
          const key = `${issuerQx}${issuerQy}`;
          if (knownIssuers.has(key)) return true;

          const [, , , isKnown] = await readContract(client, {
            abi: registryAbi,
            address: config.trustRegistry,
            functionName: "getIssuer",
            args: [issuerQx, issuerQy],
          });
          if (isKnown) knownIssuers.add(key);
          return isKnown;
        }),

      createAccount: ({ commitment, credential, report }) =>
        timed("create_account", () => createAccount(commitment, credential, report)),

      registerIssuer: (certificate) =>
        timed("register_issuer", () => registerIssuer(certificate)),
    },

    payments: {
      transfer: (params) => timed("transfer", () => transfer({ config, ...params })),
    },

    vault: {
      hold,
      held,
      release,
      remember: rememberSession,
      recall: recallSession,
      forget: forgetSession,
    },
  };
}
