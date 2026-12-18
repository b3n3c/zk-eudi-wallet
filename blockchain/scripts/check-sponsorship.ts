import hre from "hardhat";
import {
  computeIdentityCommitment,
  computeNullifier,
  locateIdentity,
  toHex32,
} from "@zk-eudi/proof-inputs";

import { createSyntheticCredential } from "./lib/credential.js";
import { encodeSignature, proveIdentity, shutdownProver } from "./lib/proof.js";
import { readDeployment } from "./lib/deployments.js";

/**
 * Checks that a real bundler accepts a sponsored UserOperation. The in-process
 * chain enforces no ERC-7562 rules, and the paymaster relies on two:
 *
 *   STO-031  it reads its own `spent` mapping during validation (needs stake)
 *   OP-041   it calls the factory's `getAccountAddress` during validation
 *
 * Self-contained: issues a synthetic credential, admits its CA, and sends an ETH
 * transfer from an account that holds only the amount it sends. Needs the
 * deployer's key, hence a local chain.
 *
 *   npm run dev:node                       # one terminal
 *   npm run dev:stack -- --no-web          # another
 *   npx hardhat run --network localhost scripts/check-sponsorship.ts
 */

const BUNDLER_URL = process.env.BUNDLER_URL ?? "http://127.0.0.1:4337/rpc";
const CA_ID = "pidissuerca02_sponsorship_check";
const PASSPHRASE = toHex32(0x5900_5012n);
const IDENTITY_SECRET = toHex32(0x5678n);

const say = (line = "") => console.log(line);

/** Gas limits large enough for deployment plus a ~4.2M verify(). */
const VERIFICATION_GAS_LIMIT = 8_000_000n;
const CALL_GAS_LIMIT = 300_000n;
const PRE_VERIFICATION_GAS = 200_000n;

const PAYMASTER_VERIFICATION_GAS_LIMIT = 150_000n;
const PAYMASTER_POSTOP_GAS_LIMIT = 45_000n;

/** What the account sends, and the only ETH it ever holds. */
const TRANSFER_VALUE = 10n ** 16n; // 0.01 ETH

async function rpc(method: string, params: unknown[]) {
  const response = await fetch(BUNDLER_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return (await response.json()) as { result?: unknown; error?: { message: string } };
}

async function main() {
  const { ethers } = await hre.network.create();
  const [deployer] = await ethers.getSigners();
  const { chainId } = await ethers.provider.getNetwork();
  const record = readDeployment(chainId);

  if (!record.paymaster) {
    throw new Error(
      "this deployment records no paymaster. Redeploy with the current " +
        "scripts/deploy.ts.",
    );
  }

  say(`Bundler   ${BUNDLER_URL}`);
  say(`Paymaster ${record.paymaster}`);

  const entryPoint = await ethers.getContractAt("EntryPointLocal", record.entryPoint);
  const registry = await ethers.getContractAt(
    "TrustAnchorRegistry",
    record.trustAnchorRegistry,
  );
  const factory = await ethers.getContractAt(
    "ZkEudiAccountFactory",
    record.accountFactory,
  );
  const paymaster = await ethers.getContractAt("ZkEudiPaymaster", record.paymaster);

  const deposit = await entryPoint.balanceOf(record.paymaster);
  const stake = (await entryPoint.getDepositInfo(record.paymaster)).stake;
  const budget = await paymaster.budgetPerAccount();
  say(
    `  deposit ${ethers.formatEther(deposit)} ETH, ` +
      `stake ${ethers.formatEther(stake)} ETH, ` +
      `budget ${ethers.formatEther(budget)} ETH per account`,
  );
  if (deposit === 0n || budget === 0n) {
    throw new Error(
      "the paymaster has no deposit or no budget, so it would refuse every " +
        "operation before a bundler got the chance to.",
    );
  }

  // A credential this registry will accept, issued for this run.
  say("\nIssuing a credential and admitting its CA");
  const credential = await createSyntheticCredential();
  await (
    await registry.setTrustAnchor(
      CA_ID,
      credential.caQx,
      credential.caQy,
      credential.caPem,
    )
  ).wait();
  await (
    await registry.registerIssuer(
      "0x" + Buffer.from(credential.certificateDer, "base64").toString("hex"),
      CA_ID,
    )
  ).wait();
  say(`  issuer ${credential.issuerQx.slice(0, 18)}... registered`);

  const identity = await locateIdentity({ presentation: credential.presentation });
  const commitment = (await computeIdentityCommitment({
    identityValue: credential.administrativeNumber,
    identityJsonLength: identity.identityJsonLength,
    passphrase: PASSPHRASE,
  })) as string;
  const sender: string = await factory.getAccountAddress(commitment);

  // The whole point: nobody sends this address gas, ever.
  const balanceBefore = await ethers.provider.getBalance(sender);
  say(`\nAccount   ${sender}`);
  say(`  balance ${ethers.formatEther(balanceBefore)} ETH, deposit ${ethers.formatEther(await entryPoint.balanceOf(sender))} ETH`);
  if (balanceBefore !== 0n) {
    throw new Error(
      `${sender} already holds ${balanceBefore} wei, so this run would not ` +
        `show whether sponsorship was what carried it`,
    );
  }

  const pack = (hi: bigint, lo: bigint) =>
    ethers.solidityPacked(["uint128", "uint128"], [hi, lo]);

  const paymasterAndData = ethers.concat([
    record.paymaster,
    ethers.zeroPadValue(ethers.toBeHex(PAYMASTER_VERIFICATION_GAS_LIMIT), 16),
    ethers.zeroPadValue(ethers.toBeHex(PAYMASTER_POSTOP_GAS_LIMIT), 16),
    commitment,
  ]);

  const recipient = ethers.Wallet.createRandom().address;
  const callData = new ethers.Interface([
    "function execute(address dest, uint256 value, bytes func)",
  ]).encodeFunctionData("execute", [recipient, TRANSFER_VALUE, "0x"]);

  const block = await ethers.provider.getBlock("latest");
  const maxPriorityFeePerGas = ethers.parseUnits("1", "gwei");
  const maxFeePerGas =
    (block!.baseFeePerGas ?? 0n) * 2n + maxPriorityFeePerGas;

  // Only the first run deploys it: initCode for an existing account fails with
  // `AA10 sender already constructed`.
  const deployed = (await ethers.provider.getCode(sender)) !== "0x";
  const factoryData = factory.interface.encodeFunctionData("createAccount", [
    commitment,
    credential.issuerQx,
    credential.issuerQy,
  ]);
  if (deployed) {
    // The account caches the issuer it validates against, and this run issued
    // a new one. Outside validation, so no rule applies.
    await (await factory.createAccount(commitment, credential.issuerQx, credential.issuerQy)).wait();
    say("  already deployed; synced this run's issuer into it");
  }

  const op = {
    sender,
    nonce: await entryPoint.getNonce(sender, 0),
    initCode: deployed
      ? "0x"
      : ethers.concat([record.accountFactory, factoryData]),
    callData,
    accountGasLimits: pack(VERIFICATION_GAS_LIMIT, CALL_GAS_LIMIT),
    preVerificationGas: PRE_VERIFICATION_GAS,
    gasFees: pack(maxPriorityFeePerGas, maxFeePerGas),
    paymasterAndData,
    signature: "0x",
  };

  const userOpHash: string = await entryPoint.getUserOpHash(op);
  say(`\nProving for ${userOpHash}`);
  const started = Date.now();
  const nullifier = (await computeNullifier(
    IDENTITY_SECRET,
    userOpHash,
  )) as string;
  const proved = await proveIdentity({
    presentation: credential.presentation,
    holderKey: credential.holderKey.privateKey,
    userOpHash,
    issuerQx: credential.issuerQx,
    issuerQy: credential.issuerQy,
    nullifier,
    identitySecret: IDENTITY_SECRET,
    passphrase: PASSPHRASE,
  });
  op.signature = encodeSignature({
    proof: proved.proof,
    issuerQx: credential.issuerQx,
    issuerQy: credential.issuerQy,
    nullifier,
    credentialExpiry: proved.credentialExpiry,
  });
  say(`  proved in ${((Date.now() - started) / 1000).toFixed(1)}s`);

  // The bundler wants the unpacked v0.8 shape, not the packed struct.
  const rpcOp = {
    sender: op.sender,
    nonce: ethers.toBeHex(op.nonce),
    ...(deployed
      ? {}
      : { factory: record.accountFactory, factoryData }),
    callData: op.callData,
    callGasLimit: ethers.toBeHex(CALL_GAS_LIMIT),
    verificationGasLimit: ethers.toBeHex(VERIFICATION_GAS_LIMIT),
    preVerificationGas: ethers.toBeHex(PRE_VERIFICATION_GAS),
    maxFeePerGas: ethers.toBeHex(maxFeePerGas),
    maxPriorityFeePerGas: ethers.toBeHex(maxPriorityFeePerGas),
    paymaster: record.paymaster,
    paymasterVerificationGasLimit: ethers.toBeHex(
      PAYMASTER_VERIFICATION_GAS_LIMIT,
    ),
    paymasterPostOpGasLimit: ethers.toBeHex(PAYMASTER_POSTOP_GAS_LIMIT),
    paymasterData: commitment,
    signature: op.signature,
  };

  // Exactly what it is about to send: the paymaster must pay all the gas.
  await ethers.provider.send("hardhat_setBalance", [
    sender,
    ethers.toBeHex(TRANSFER_VALUE),
  ]);
  say(`\nSending ${ethers.formatEther(TRANSFER_VALUE)} ETH to ${recipient}`);
  say(`  the account holds exactly that, and nothing for gas`);

  say("\nSubmitting to the bundler");
  const sent = await rpc("eth_sendUserOperation", [rpcOp, record.entryPoint]);
  if (sent.error) {
    say(`  REJECTED: ${sent.error.message}`);
    throw new Error(
      `the bundler refused the sponsored operation: ${sent.error.message}`,
    );
  }
  say(`  accepted: ${sent.result}`);

  say("\nWaiting for inclusion");
  let receipt: any;
  for (let attempt = 0; attempt < 60 && !receipt; attempt++) {
    const polled = await rpc("eth_getUserOperationReceipt", [sent.result]);
    receipt = polled.result;
    if (!receipt) await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  if (!receipt) throw new Error("the bundler accepted it but never included it");

  say(`  transaction ${receipt.receipt.transactionHash}`);
  say(`  success     ${receipt.success}`);
  say(`  paid by     ${receipt.paymaster ?? "(none)"}`);
  say(`  actual gas  ${BigInt(receipt.actualGasUsed)}`);

  const received = await ethers.provider.getBalance(recipient);
  const balanceAfter = await ethers.provider.getBalance(sender);
  const depositAfter = await entryPoint.balanceOf(sender);
  const spent = await paymaster.spent(sender);

  say("\nAfterwards");
  say(`  recipient received       ${ethers.formatEther(received)} ETH`);
  say(`  account balance          ${ethers.formatEther(balanceAfter)} ETH`);
  say(`  account deposit          ${ethers.formatEther(depositAfter)} ETH`);
  say(`  paymaster spent on it    ${ethers.formatEther(spent)} ETH`);

  if (!receipt.success) throw new Error("the operation reverted during execution");
  if (received !== TRANSFER_VALUE) {
    throw new Error(
      `the recipient was supposed to receive ${TRANSFER_VALUE} wei, not ${received}`,
    );
  }
  if (balanceAfter !== 0n || depositAfter !== 0n) {
    throw new Error(
      "the account was supposed to pay nothing, but it holds " +
        `${balanceAfter} wei and ${depositAfter} wei of deposit`,
    );
  }
  if (spent === 0n) throw new Error("the paymaster booked nothing");

  say(
    `\n  A wallet nobody has ever sent gas deployed itself and made a transfer, ` +
      `\n  and a canonical bundler accepted the operation that did it.`,
  );

  await checkValidationRules(ethers, paymaster, op, userOpHash, record);

  await shutdownProver();
}

/**
 * Opcodes ERC-7562 forbids an entity during validation. All of them make the
 * result depend on something that can differ between the moment a bundler
 * simulates an operation and the moment it lands in a block.
 */
const BANNED_OPCODES = new Set([
  "GASPRICE",
  "GASLIMIT",
  "DIFFICULTY",
  "PREVRANDAO",
  "TIMESTAMP",
  "BASEFEE",
  "BLOCKHASH",
  "NUMBER",
  "SELFBALANCE",
  "BALANCE",
  "ORIGIN",
  "COINBASE",
  "BLOBHASH",
  "BLOBBASEFEE",
  "CREATE",
  // CREATE2 is allowed during validation only for the factory, deploying the
  // sender. A paymaster using it is a violation regardless of what it makes.
  "CREATE2",
  "SELFDESTRUCT",
]);

/**
 * Checks what the local bundler cannot: Voltaire runs `--unsafe` because Anvil
 * lacks JS tracers, but plain struct logs of `validatePaymasterUserOp` suffice to
 * assert that no banned opcode runs and every SLOAD hits the paymaster's own
 * storage (STO-031), so the factory call touches no storage.
 */
async function checkValidationRules(
  ethers: any,
  paymaster: any,
  op: Record<string, unknown>,
  userOpHash: string,
  record: Record<string, any>,
) {
  say("\nERC-7562, checked directly");

  const data = paymaster.interface.encodeFunctionData(
    "validatePaymasterUserOp",
    [op, userOpHash, ethers.parseEther("0.2")],
  );

  let trace: any;
  try {
    trace = await ethers.provider.send("debug_traceCall", [
      { from: record.entryPoint, to: record.paymaster, data },
      "latest",
      { disableMemory: true, disableReturnData: true, disableStorage: true },
    ]);
  } catch (error) {
    say(
      `  skipped: this node has no debug_traceCall ` +
        `(${error instanceof Error ? error.message.split("\n")[0] : String(error)})`,
    );
    return;
  }

  const logs: any[] = trace.structLogs ?? [];
  if (logs.length === 0) {
    say("  skipped: the trace came back with no struct logs");
    return;
  }

  // Which contract's storage a frame would touch. CALL and STATICCALL move it
  // to the callee; DELEGATECALL and CALLCODE deliberately do not.
  const frames: string[] = [String(record.paymaster).toLowerCase()];
  const banned: string[] = [];
  const foreignReads: string[] = [];
  const visited = new Set<string>();
  let pending: string | undefined;

  for (const log of logs) {
    while (frames.length > log.depth) frames.pop();
    if (frames.length < log.depth && pending) frames.push(pending);
    pending = undefined;

    const here = frames[frames.length - 1]!;
    visited.add(here);

    if (BANNED_OPCODES.has(log.op)) banned.push(`${log.op} in ${here}`);

    if (log.op === "SLOAD" || log.op === "SSTORE") {
      if (here !== String(record.paymaster).toLowerCase()) {
        foreignReads.push(`${log.op} on ${here}`);
      }
    }

    if (["CALL", "STATICCALL", "DELEGATECALL", "CALLCODE"].includes(log.op)) {
      const stack: string[] = log.stack ?? [];
      // Geth struct logs put the top of the stack last: gas, then address.
      const target = stack[stack.length - 2];
      pending =
        log.op === "CALL" || log.op === "STATICCALL"
          ? "0x" + String(target).slice(-40).toLowerCase()
          : here;
    }
  }

  say(`  ${logs.length} opcodes across ${visited.size} contract(s)`);
  say(`    contracts touched      ${[...visited].join(", ")}`);
  say(`    banned opcodes         ${banned.length === 0 ? "none" : banned.join(", ")}`);
  say(
    `    storage outside itself ${foreignReads.length === 0 ? "none" : foreignReads.join(", ")}`,
  );

  if (banned.length > 0 || foreignReads.length > 0) {
    throw new Error(
      "paymaster validation breaks ERC-7562, so a bundler enforcing the rules " +
        "would drop every sponsored operation even though this one was included",
    );
  }

  say(
    "\n  Nothing a bundler enforcing ERC-7562 would object to: the factory call\n" +
      "  reads only immutables, and the one mapping read is the paymaster's own.",
  );
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
