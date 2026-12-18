import {
  createPublicClient,
  http,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import {
  estimateMaxPriorityFeePerGas,
  getBalance,
  getBlock,
  getTransaction,
} from "viem/actions";
import { createBundlerClient, entryPoint08Address } from "viem/account-abstraction";
import { createPimlicoClient } from "permissionless/clients/pimlico";

import { capture, capturing } from "./capture.js";
import { loadConfig, type AppConfig } from "./config.js";
import { toZkEudiSmartAccount, type AccountIdentity } from "./zkEudiAccount.js";
import type { PidCredential } from "./pidCredential.js";
import { timed } from "./timing.js";

/**
 * Measured with `npm test`: `HonkVerifier.verify` costs ~4.19M gas, and
 * `verificationGasLimit` must also cover deploying the account from initCode.
 */
const GAS = {
  callGasLimit: 200_000n,
  verificationGasLimit: 8_000_000n,
  preVerificationGas: 200_000n,
} as const;

/**
 * The paymaster's gas limits, supplied explicitly because estimating them with
 * the stub signature makes the verifier revert. postOp is deliberately tight:
 * EntryPoint v0.8 bills 10% of unused gas past 40,000.
 */
const PAYMASTER_GAS = {
  paymasterVerificationGasLimit: 150_000n,
  paymasterPostOpGasLimit: 45_000n,
} as const;

/**
 * Asks the bundler for gas prices, falling back to the chain (Voltaire has no
 * `pimlico_getUserOperationGasPrice`). Doubled because fees are fixed before
 * proving, which takes fifteen seconds or more.
 */
async function feesFor(config: AppConfig, client: PublicClient) {
  try {
    const pimlico = createPimlicoClient({
      chain: config.chain,
      transport: http(config.bundlerUrl),
      entryPoint: { address: entryPoint08Address, version: "0.8" },
    });
    const { standard } = await pimlico.getUserOperationGasPrice();
    return standard;
  } catch {
    const [block, priority] = await Promise.all([
      getBlock(client),
      estimateMaxPriorityFeePerGas(client),
    ]);
    const maxPriorityFeePerGas = priority * 2n;
    return {
      maxPriorityFeePerGas,
      maxFeePerGas: (block.baseFeePerGas ?? 0n) * 2n + maxPriorityFeePerGas,
    };
  }
}

/**
 * End to end: EUDI credential in, transaction hash out. The browser proves
 * locally and posts the UserOperation straight to the bundler.
 */
export async function sendPidUserOp(params: {
  /** Who the account belongs to. Known from opening the wallet. */
  identity: AccountIdentity;
  /**
   * Asks the wallet to consent to one operation, by its hash. Called once,
   * from inside signing, after the operation is fully built.
   */
  requestCredential: (userOpHash: Hex) => Promise<PidCredential>;
  config?: AppConfig;
  /** The holder's secret. Determines which account this is. */
  passphrase: Hex;
  /**
   * What the account should do once the proof clears. A transfer passes
   * `{ to, value }` with no data.
   */
  call: { to: Address; value?: bigint; data?: Hex };
  /**
   * Called as each step completes. Proving runs for fifteen seconds or more,
   * which on a phone is exactly when the tab is most likely to be evicted.
   */
  onProgress?: (line: string) => void;
}) {
  const config = params.config ?? loadConfig();
  const report = params.onProgress ?? (() => {});

  const publicClient = createPublicClient({
    chain: config.chain,
    transport: http(config.rpcUrl),
  });

  report("Checking the issuer against the registry...");
  const account = await toZkEudiSmartAccount({
    client: publicClient,
    factoryAddress: config.accountFactory,
    registryAddress: config.trustRegistry,
    identity: params.identity,
    requestCredential: params.requestCredential,
    passphrase: params.passphrase,
    onProgress: report,
  });

  report(`Account: ${account.address}`);

  // Sponsored, the account needs only what it is sending; unsponsored, it also
  // has to cover its own prefund, and somebody has to have given it that.
  const sending = params.call.value ?? 0n;
  if (config.paymaster) {
    report(`Gas paid by the paymaster at ${config.paymaster}`);
    if (sending > 0n) await fundOnLocalNode(publicClient, account.address, sending, 0n);
  } else {
    await fundOnLocalNode(publicClient, account.address, sending, 10n ** 18n);
  }

  const bundlerClient = createBundlerClient({
    account,
    chain: config.chain,
    transport: http(config.bundlerUrl),
  });

  const fees = await feesFor(config, publicClient);
  report("Building the operation, then asking your wallet to sign it...");

  // `paymasterData` is the identity commitment, from which the paymaster re-derives
  // the sender's address. It is already the address's CREATE2 salt, so it discloses nothing new.
  const sponsorship = config.paymaster
    ? {
        paymaster: config.paymaster,
        paymasterData: params.identity.commitment,
        ...PAYMASTER_GAS,
      }
    : {};

  // Gas limits are explicit, not estimated: the proof commits to userOpHash, which
  // covers them, and estimating with the stub signature makes the verifier revert.
  const { call } = params;
  const hash = await timed("send_user_operation", () =>
    bundlerClient.sendUserOperation({
      account,
      calls: [
        {
          to: call.to,
          value: call.value ?? 0n,
          data: call.data ?? "0x",
        },
      ],
      ...GAS,
      ...sponsorship,
      maxFeePerGas: fees.maxFeePerGas,
      maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
    }),
  );

  report(`Proof accepted by the bundler. UserOperation ${hash}`);
  report("Waiting for it to be included...");
  const receipt = await timed("receipt", () =>
    bundlerClient.waitForUserOperationReceipt({ hash }),
  );

  // What finally reached the chain: the bundler's handleOps transaction, whose
  // calldata carries this operation, proof included.
  capture("10-receipt.json", receipt);
  if (capturing()) {
    capture(
      "11-transaction.json",
      await getTransaction(publicClient, { hash: receipt.receipt.transactionHash }),
    );
  }

  return {
    userOpHash: hash,
    accountAddress: account.address,
    transactionHash: receipt.receipt.transactionHash,
    success: receipt.success,
  };
}

/**
 * Development only: gives a counterfactual account ETH through `anvil_setBalance`.
 * `float` is the EntryPoint prefund, zero when a paymaster sponsors the operation.
 * Elsewhere the call is ignored and the operation fails with `AA21`.
 */
async function fundOnLocalNode(
  client: PublicClient,
  address: Address,
  sending: bigint,
  float: bigint,
) {
  if (!import.meta.env.DEV) return;

  // Tops up to a fixed float rather than to "however much is needed", so a
  // transfer that would leave nothing for gas is still a visible failure.
  const balance = await getBalance(client, { address });
  if (balance >= float + sending) return;

  try {
    await client.request({
      method: "anvil_setBalance" as never,
      params: [address, `0x${(float + sending).toString(16)}`] as never,
    });
    console.debug(`[dev] funded ${address} on the local node`);
  } catch {
    // Not a local node, or the method is disabled. The bundler will say so.
  }
}
