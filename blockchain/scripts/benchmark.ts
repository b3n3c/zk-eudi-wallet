import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import hre from "hardhat";
import {
  PUBLIC_INPUT_COUNT,
  computeIdentityCommitment,
  computeNullifier,
  locateIdentity,
  toHex32,
} from "@zk-eudi/proof-inputs";

import { createSyntheticCredential } from "./lib/credential.js";
import {
  encodeSignature,
  proveIdentity,
  executeCircuit,
  shutdownProver,
} from "./lib/proof.js";
import {
  HONK_VERIFIER,
  HONK_VERIFIER_OPTIMIZED,
  deployHonkVerifier,
} from "./lib/verifier.js";

/**
 * Gas and timing benchmark across four arms:
 *
 *   A  plain EOA transfer, identity checked off chain
 *   B  ZkEudiDirectWallet called by an EOA       (B - A: on-chain ZK identity)
 *   C  ZkEudiSmartAccount through EntryPoint     (C - B: Account Abstraction)
 *   D  C, paid for by ZkEudiPaymaster            (D - C: sponsorship)
 *
 * Gas is deterministic, so it is measured once per configuration; timings are
 * repeated. Results are written as CSV to `benchmark/results/`.
 *
 *   npx hardhat run scripts/benchmark.ts
 *   RUNS=10 BUNDLES=1,2,4,8 npx hardhat run scripts/benchmark.ts
 *
 * VERIFIER=optimized uses the gas-optimised verifier (`npm run gen:verifier:bench`);
 * the proofs and timings do not change, so RUNS=0 skips them:
 *
 *   VERIFIER=optimized RUNS=0 BUNDLES=1,2,4,8,16,17 \
 *     OUT=../benchmark/results/optimized npx hardhat run scripts/benchmark.ts
 */

const RUNS = Number(process.env.RUNS ?? 5);
const BUNDLES = (process.env.BUNDLES ?? "1,2,3,5")
  .split(",")
  .map((n) => Number(n.trim()))
  .filter((n) => n > 0)
  .sort((a, b) => a - b);
const OUT_DIR = process.env.OUT ?? "../benchmark/results";
const VERIFIER = process.env.VERIFIER ?? "shipped";
if (VERIFIER !== "shipped" && VERIFIER !== "optimized") {
  throw new Error(`VERIFIER must be "shipped" or "optimized", not "${VERIFIER}"`);
}
const VERIFIER_TEMPLATE =
  VERIFIER === "optimized"
    ? "barretenberg gas-optimised template (native bb --optimized)"
    : "barretenberg default template (bb.js), as shipped";

const CA_ID = "pidissuerca02_synthetic";
const PASSPHRASE = toHex32(0x1234n);
const IDENTITY_SECRET = toHex32(0x5678n);

/** Arm D's account: same credential, different passphrase, so a never-funded address. */
const PASSPHRASE_SPONSORED = toHex32(0x9abcn);

/** Enough for account deployment plus a ~4.2M verify(). */
const DEPLOY_VERIFICATION_GAS_LIMIT = 8_000_000n;
/**
 * Steady state needs no deployment headroom. The EntryPoint reserves each
 * operation's declared verification gas, so an over-generous limit shrinks
 * how many operations fit in a block.
 */
const VERIFICATION_GAS_LIMIT = 5_000_000n;
const CALL_GAS_LIMIT = 300_000n;
const PRE_VERIFICATION_GAS = 200_000n;

/** One CREATE2 address derivation in the factory, plus at most one SLOAD. */
const PAYMASTER_VERIFICATION_GAS_LIMIT = 150_000n;
/**
 * Deliberately tight: EntryPoint v0.8 bills 10% of unused postOp gas once the
 * slack passes 40,000, and 45,000 stays under that for a cold or warm slot.
 */
const PAYMASTER_POSTOP_GAS_LIMIT = 45_000n;

/** Lifetime sponsorship per account in the metered configuration. */
const BUDGET_PER_ACCOUNT = 10n ** 18n; // 1 ETH

/**
 * EIP-7825's per-transaction gas cap: 2^24, regardless of the block limit.
 * At roughly 4.2M gas per operation, three fit and four do not.
 */
const TX_GAS_CAP = 16_777_216;

type Row = Record<string, string | number>;

class Table {
  private readonly rows: Row[] = [];
  constructor(
    private readonly name: string,
    private readonly columns: string[],
  ) {}

  add(row: Row) {
    this.rows.push(row);
    return row;
  }

  write(dir: string) {
    const escape = (value: string | number) => {
      const text = String(value);
      return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
    };
    const body = [
      this.columns.join(","),
      ...this.rows.map((r) => this.columns.map((c) => escape(r[c] ?? "")).join(",")),
    ].join("\n");
    fs.writeFileSync(path.join(dir, `${this.name}.csv`), body + "\n");
    return this.rows.length;
  }
}

const gas = new Table("gas", [
  "arm",
  "operation",
  "configuration",
  "gas_used",
  "note",
]);
const timing = new Table("timing", ["phase", "run", "ms"]);
const size = new Table("size", ["artifact", "bytes", "note"]);
const bundle = new Table("bundle", [
  "bundle_size",
  "total_gas",
  "gas_per_op",
  "calldata_bytes",
  "calldata_bytes_per_op",
]);
const meta = new Table("meta", ["key", "value"]);

const pct = (values: number[], p: number) => {
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[index]!;
};

function summarise(phase: string, samples: number[]) {
  const mean = samples.reduce((a, b) => a + b, 0) / samples.length;
  say(
    `  ${phase.padEnd(24)} n=${samples.length}  ` +
      `median ${pct(samples, 50).toFixed(0)}ms  ` +
      `mean ${mean.toFixed(0)}ms  ` +
      `min ${Math.min(...samples).toFixed(0)}  ` +
      `max ${Math.max(...samples).toFixed(0)}`,
  );
}

const byteLength = (hex: string) => (hex.length - 2) / 2;

/** The installed version of a package, found the way Node's resolver would. */
function packageVersion(name: string): string {
  for (let dir = process.cwd(); ; dir = path.dirname(dir)) {
    const manifest = path.join(dir, "node_modules", name, "package.json");
    if (fs.existsSync(manifest)) return JSON.parse(fs.readFileSync(manifest, "utf8")).version;
    if (path.dirname(dir) === dir) return "unknown";
  }
}

/** Synchronous stdout: `console.log` buffers when piped, and a killed run would show nothing. */
const say = (line = "") => fs.writeSync(1, `${line}\n`);

function heading(text: string) {
  say(`\n${text}\n${"-".repeat(text.length)}`);
}

async function main() {
  const { ethers, networkHelpers } = await hre.network.create();
  const [deployer, beneficiary, recipient] = await ethers.getSigners();
  const { chainId } = await ethers.provider.getNetwork();

  const pack = (hi: bigint, lo: bigint) =>
    ethers.solidityPacked(["uint128", "uint128"], [hi, lo]);

  heading("Setting up");
  const entryPoint = await ethers.deployContract("EntryPointLocal");
  const registry = await ethers.deployContract("TrustAnchorRegistry");
  const { verifier, libraries: verifierLibraries } = await deployHonkVerifier(
    ethers,
    VERIFIER === "optimized" ? HONK_VERIFIER_OPTIMIZED : HONK_VERIFIER,
  );
  const factory = await ethers.deployContract("ZkEudiAccountFactory", [
    await entryPoint.getAddress(),
    await registry.getAddress(),
    await verifier.getAddress(),
  ]);
  await (
    await factory.addStake(86_400, { value: ethers.parseEther("0.1") })
  ).wait();

  const paymaster = await ethers.deployContract("ZkEudiPaymaster", [
    await entryPoint.getAddress(),
    await factory.getAddress(),
  ]);
  await paymaster.waitForDeployment();
  const paymasterAddress = await paymaster.getAddress();

  const paymasterDeploy = await ethers.provider.getTransactionReceipt(
    paymaster.deploymentTransaction()!.hash,
  );
  gas.add({
    arm: "D",
    operation: "deployPaymaster",
    configuration: "one paymaster serves every account of one factory",
    gas_used: Number(paymasterDeploy!.gasUsed),
    note: "one-off, amortised over every holder rather than over one",
  });

  // The deposit pays for operations; the stake lets a bundler accept a paymaster
  // that reads its own storage during validation (ERC-7562 STO-031).
  await (await paymaster.deposit({ value: ethers.parseEther("10") })).wait();
  await (
    await paymaster.addStake(86_400, { value: ethers.parseEther("0.1") })
  ).wait();

  const credential = await createSyntheticCredential();

  const anchorReceipt = await (
    await registry.setTrustAnchor(
      CA_ID,
      credential.caQx,
      credential.caQy,
      credential.caPem,
    )
  ).wait();
  gas.add({
    arm: "lifecycle",
    operation: "setTrustAnchor",
    configuration: "registry owner admits a CA",
    gas_used: Number(anchorReceipt!.gasUsed),
    note: "governance, once per CA; most of it is the PEM kept for auditing",
  });

  // An identity operation in its own right, paid by a relying party rather than a holder.
  const registerReceipt = await (
    await registry.registerIssuer(
      "0x" + Buffer.from(credential.certificateDer, "base64").toString("hex"),
      CA_ID,
    )
  ).wait();
  gas.add({
    arm: "shared",
    operation: "registerIssuer",
    configuration: "on-chain X.509 chain verification",
    gas_used: Number(registerReceipt!.gasUsed),
    note: "SHA-384 over the TBSCertificate, then P-256, once per issuer",
  });

  const identity = await locateIdentity({ presentation: credential.presentation });
  const identityCommitment = (await computeIdentityCommitment({
    identityValue: credential.administrativeNumber,
    identityJsonLength: identity.identityJsonLength,
    passphrase: PASSPHRASE,
  })) as string;

  const accountAddress = await factory.getAccountAddress(identityCommitment);
  await networkHelpers.setBalance(accountAddress, ethers.parseEther("100"));

  const proveParamsFor = (
    opHash: string,
    nullifier: string,
    passphrase: string = PASSPHRASE,
  ) => ({
    presentation: credential.presentation,
    holderKey: credential.holderKey.privateKey,
    userOpHash: opHash,
    issuerQx: credential.issuerQx,
    issuerQy: credential.issuerQy,
    nullifier,
    identitySecret: IDENTITY_SECRET,
    passphrase,
  });
  const proveFor = (
    opHash: string,
    nullifier: string,
    passphrase: string = PASSPHRASE,
  ) => proveIdentity(proveParamsFor(opHash, nullifier, passphrase));

  say(`  chain ${chainId}, verifier ${await verifier.getAddress()}`);

  heading("Arm A — a plain EOA transfer");
  const plain = await (
    await deployer.sendTransaction({
      to: recipient.address,
      value: ethers.parseEther("0.01"),
    })
  ).wait();
  gas.add({
    arm: "A",
    operation: "transfer",
    configuration: "EOA -> EOA",
    gas_used: Number(plain!.gasUsed),
    note: "identity verified off chain; the chain sees only a transfer",
  });
  say(`  transfer                 ${plain!.gasUsed} gas`);

  heading("Arm B — ZK identity, no Account Abstraction");
  const direct = await ethers.deployContract("ZkEudiDirectWallet", [
    await verifier.getAddress(),
    await registry.getAddress(),
    identityCommitment,
    credential.issuerQx,
    credential.issuerQy,
  ]);
  await direct.waitForDeployment();
  const directAddress = await direct.getAddress();
  await networkHelpers.setBalance(directAddress, ethers.parseEther("100"));

  const directDeploy = await ethers.provider.getTransactionReceipt(
    direct.deploymentTransaction()!.hash,
  );
  gas.add({
    arm: "B",
    operation: "deployWallet",
    configuration: "constructor pins the issuer",
    gas_used: Number(directDeploy!.gasUsed),
    note: "one-off, amortised over the wallet's life",
  });

  const bValue = ethers.parseEther("0.01");
  const bOpHash: string = await direct.operationHash(
    recipient.address,
    bValue,
    await direct.nonce(),
  );
  const bNullifier = (await computeNullifier(IDENTITY_SECRET, bOpHash)) as string;
  const bProved = await proveFor(bOpHash, bNullifier);

  const bTx = await direct.transferWithProof(
    bProved.proof,
    bNullifier,
    bProved.credentialExpiry,
    recipient.address,
    bValue,
  );
  const bReceipt = await bTx.wait();
  const bCalldata = (await ethers.provider.getTransaction(bTx.hash))!.data;

  gas.add({
    arm: "B",
    operation: "transferWithProof",
    configuration: "EOA -> wallet, proof authorises the action",
    gas_used: Number(bReceipt!.gasUsed),
    note: "no EntryPoint, no bundler, no prefund",
  });
  size.add({
    artifact: "B_transaction_calldata",
    bytes: byteLength(bCalldata),
    note: "proof + nullifier + expiry + destination",
  });
  say(`  transferWithProof        ${bReceipt!.gasUsed} gas`);
  say(`  calldata                 ${byteLength(bCalldata)} bytes`);

  // The verifier alone, so B and C can both be decomposed. Copied out of
  // ethers' frozen Result, which the encoder would otherwise try to mutate.
  const publicInputs: string[] = Array.from(
    await direct.publicInputsFor(bOpHash, bNullifier, bProved.credentialExpiry),
  );
  // Sent, and read from the receipt: estimateGas answers how much a caller
  // must forward, which the 63/64 rule puts above what verification burns.
  const verifyRequired = await verifier.verify.estimateGas(bProved.proof, publicInputs);
  const verifyReceipt = await (
    await verifier.verify.send(bProved.proof, publicInputs, {
      gasLimit: verifyRequired + 100_000n,
    })
  ).wait();
  const verifyGas = verifyReceipt!.gasUsed;
  gas.add({
    arm: "shared",
    operation: "verify",
    configuration: `HonkVerifier.verify, ${PUBLIC_INPUT_COUNT} public inputs, ${VERIFIER} verifier`,
    gas_used: Number(verifyGas),
    note:
      `the SNARK itself; paid by both B and C. A caller must forward ` +
      `${verifyRequired} for it to succeed (estimateGas), which is what ` +
      `verificationGasLimit has to cover`,
  });
  say(`  verify() alone           ${verifyGas} gas (needs ${verifyRequired} forwarded)`);

  heading("Arm C — the same identity, through ERC-4337");
  const callData = new ethers.Interface([
    "function execute(address dest, uint256 value, bytes func)",
  ]).encodeFunctionData("execute", [recipient.address, bValue, "0x"]);

  /**
   * `paymasterAndData` under EntryPoint v0.8: the paymaster, its verification
   * gas limit and its postOp gas limit as 20 + 16 + 16 bytes, then whatever
   * the paymaster wants. `ZkEudiPaymaster` wants the identity commitment, so
   * it can re-derive the sender's CREATE2 address instead of storing one.
   */
  const paymasterAndDataFor = (commitment: string) =>
    ethers.concat([
      paymasterAddress,
      ethers.zeroPadValue(
        ethers.toBeHex(PAYMASTER_VERIFICATION_GAS_LIMIT),
        16,
      ),
      ethers.zeroPadValue(ethers.toBeHex(PAYMASTER_POSTOP_GAS_LIMIT), 16),
      commitment,
    ]);

  const buildOp = async (
    nonce: bigint,
    withInitCode: boolean,
    options: { sender?: string; commitment?: string; sponsored?: boolean } = {},
  ) => {
    const commitment = options.commitment ?? identityCommitment;
    return {
      sender: options.sender ?? accountAddress,
      nonce,
      initCode: withInitCode
        ? ethers.concat([
            await factory.getAddress(),
            factory.interface.encodeFunctionData("createAccount", [
              commitment,
              credential.issuerQx,
              credential.issuerQy,
            ]),
          ])
        : "0x",
      callData,
      accountGasLimits: pack(
        withInitCode ? DEPLOY_VERIFICATION_GAS_LIMIT : VERIFICATION_GAS_LIMIT,
        CALL_GAS_LIMIT,
      ),
      preVerificationGas: PRE_VERIFICATION_GAS,
      gasFees: pack(ethers.parseUnits("1", "gwei"), ethers.parseUnits("20", "gwei")),
      paymasterAndData: options.sponsored ? paymasterAndDataFor(commitment) : "0x",
      signature: "0x",
    };
  };

  const signOp = async (op: any, passphrase: string = PASSPHRASE) => {
    const hash: string = await entryPoint.getUserOpHash(op);
    const nullifier = (await computeNullifier(IDENTITY_SECRET, hash)) as string;
    const proved = await proveFor(hash, nullifier, passphrase);
    op.signature = encodeSignature({
      proof: proved.proof,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier,
      credentialExpiry: proved.credentialExpiry,
    });
    return { op, proved };
  };

  // The first operation carries initCode, so it pays for the account too.
  const first = await signOp(await buildOp(0n, true));
  const deployTx = await entryPoint.handleOps([first.op], beneficiary.address);
  const deployReceipt = await deployTx.wait();
  gas.add({
    arm: "C",
    operation: "handleOps",
    configuration: "first operation, deploys the account from initCode",
    gas_used: Number(deployReceipt!.gasUsed),
    note: "one-off; the account exists afterwards",
  });
  say(`  first op (deploys)       ${deployReceipt!.gasUsed} gas`);

  size.add({
    artifact: "C_userop_signature",
    bytes: byteLength(first.op.signature),
    note: "proof + issuer key + nullifier + expiry",
  });

  const block = await ethers.provider.getBlock("latest");
  const blockGasLimit = Number(block!.gasLimit);
  say(`  block gas limit          ${blockGasLimit.toLocaleString("en-US")}`);
  say(`  transaction gas cap      ${TX_GAS_CAP.toLocaleString("en-US")} (EIP-7825)`);

  // Steady state, and the bundle sweep. One pool of proofs, replayed against a
  // snapshot so each bundle size starts from the same state.
  const maxBundle = Math.max(...BUNDLES);
  const pool: any[] = [];
  for (let i = 0; i < maxBundle; i++) {
    const nonce = await entryPoint.getNonce(accountAddress, 0);
    const built = await signOp(await buildOp(nonce + BigInt(i), false));
    pool.push(built.op);
    say(`  proved bundle op ${i + 1}/${maxBundle}`);
  }

  let perOp = 0;
  for (const k of BUNDLES) {
    const snapshot = await ethers.provider.send("evm_snapshot", []);
    try {
      // An explicit limit: eth_estimateGas binary-searches, and its low attempts make
      // `verify` run out of gas, which the account reports as a signature failure.
      const tx = await entryPoint.handleOps(
        pool.slice(0, k),
        beneficiary.address,
        {
          gasLimit: Math.min(
            TX_GAS_CAP,
            blockGasLimit,
            6_500_000 * k + 2_000_000,
          ),
        },
      );
      const receipt = await tx.wait();
      const data = (await ethers.provider.getTransaction(tx.hash))!.data;

      const total = Number(receipt!.gasUsed);
      perOp = Math.round(total / k);
      bundle.add({
        bundle_size: k,
        total_gas: total,
        gas_per_op: Math.round(total / k),
        calldata_bytes: byteLength(data),
        calldata_bytes_per_op: Math.round(byteLength(data) / k),
      });
      if (k === 1) {
        gas.add({
          arm: "C",
          operation: "handleOps",
          configuration: "steady state, account already deployed",
          gas_used: total,
          note: "bundle of one",
        });
        size.add({
          artifact: "C_transaction_calldata",
          bytes: byteLength(data),
          note: "one UserOperation inside handleOps",
        });
      }
      say(
        `  bundle of ${String(k).padStart(2)}            ` +
          `${total} gas total, ${Math.round(total / k)} per op`,
      );
    } catch (error) {
      // A real capacity ceiling, not a harness bug: `AA24` with the shipped verifier
      // (out of gas during validation), `AA95` with a cheaper one (during execution).
      const reason = error instanceof Error ? error.message.split("\n")[0] : String(error);
      const how = reason.includes("AA24")
        ? "Reported as AA24 because the account catches the resulting out-of-gas inside verify()"
        : reason.includes("AA95")
          ? "Every operation passed validation, and the bundle ran out of gas executing them"
          : "Rejected";
      say(`  bundle of ${String(k).padStart(2)}            did not fit: ${reason}`);
      gas.add({
        arm: "C",
        operation: "handleOps",
        configuration: `bundle of ${k}`,
        gas_used: 0,
        note:
          `${k} x ~${(perOp / 1e6).toFixed(2)}M gas exceeds the EIP-7825 transaction cap of ` +
          `${TX_GAS_CAP} (the ${blockGasLimit} block limit is not the binding ` +
          `constraint). ${how}: ${reason}`,
      });
    } finally {
      await ethers.provider.send("evm_revert", [snapshot]);
    }
  }

  heading("Arm D — the same identity, sponsored");

  // The same credential under a different passphrase: a different commitment,
  // so a different address, which no one has ever sent gas to.
  const sponsoredCommitment = (await computeIdentityCommitment({
    identityValue: credential.administrativeNumber,
    identityJsonLength: identity.identityJsonLength,
    passphrase: PASSPHRASE_SPONSORED,
  })) as string;
  const sponsoredAddress = await factory.getAccountAddress(sponsoredCommitment);

  say(`  account                  ${sponsoredAddress}`);
  say(`  balance                  ${ethers.formatEther(bValue)} ETH (the transfer, no gas)`);

  /**
   * Gives the account exactly what it is about to send. Unlike arm C's, it never
   * prefunds the EntryPoint, so nothing it holds pays for gas.
   */
  const sendSponsored = async (op: any) => {
    await networkHelpers.setBalance(sponsoredAddress, bValue);
    const tx = await entryPoint.handleOps([op], beneficiary.address);
    const receipt = await tx.wait();

    // The payload left and the gas was somebody else's: nothing of either
    // remains, and the account never held a deposit to spend.
    const balance = await ethers.provider.getBalance(sponsoredAddress);
    const deposit = await entryPoint.balanceOf(sponsoredAddress);
    if (balance !== 0n || deposit !== 0n) {
      throw new Error(
        `arm D was supposed to spend nothing on gas, but the account holds ` +
          `${balance} wei and ${deposit} wei of deposit`,
      );
    }

    // A UserOperation whose *execution* reverted still lands in a block and
    // still burns gas, so a silently failed transfer would be measured as if
    // it had worked and quietly undercount arm D.
    const [event] = await entryPoint.queryFilter(
      entryPoint.filters.UserOperationEvent(),
      receipt!.blockNumber,
      receipt!.blockNumber,
    );
    if (!event?.args?.success) {
      throw new Error(
        `the sponsored operation reverted during execution, so its gas is not ` +
          `comparable with arm C's`,
      );
    }

    return { receipt, tx };
  };

  await (await paymaster.setBudgetPerAccount(BUDGET_PER_ACCOUNT)).wait();

  const sponsoredFirst = await signOp(
    await buildOp(0n, true, {
      sender: sponsoredAddress,
      commitment: sponsoredCommitment,
      sponsored: true,
    }),
    PASSPHRASE_SPONSORED,
  );
  const { receipt: dDeployReceipt } = await sendSponsored(sponsoredFirst.op);
  gas.add({
    arm: "D",
    operation: "handleOps",
    configuration: "first operation, deploys the account, paymaster pays",
    gas_used: Number(dDeployReceipt!.gasUsed),
    note: "the account was never sent gas; compare with arm C's first operation",
  });
  say(`  first op (deploys)       ${dDeployReceipt!.gasUsed} gas`);

  const dSteadyNonce = await entryPoint.getNonce(sponsoredAddress, 0);
  const sponsoredSteady = await signOp(
    await buildOp(dSteadyNonce, false, {
      sender: sponsoredAddress,
      commitment: sponsoredCommitment,
      sponsored: true,
    }),
    PASSPHRASE_SPONSORED,
  );
  const { receipt: dReceipt, tx: dTx } = await sendSponsored(sponsoredSteady.op);
  const dCalldata = (await ethers.provider.getTransaction(dTx.hash))!.data;
  gas.add({
    arm: "D",
    operation: "handleOps",
    configuration: "steady state, metered (postOp books the cost)",
    gas_used: Number(dReceipt!.gasUsed),
    note: "bundle of one, paymaster pays, per-account budget enforced",
  });
  size.add({
    artifact: "D_transaction_calldata",
    bytes: byteLength(dCalldata),
    note: "one sponsored UserOperation inside handleOps",
  });
  say(`  steady, metered          ${dReceipt!.gasUsed} gas`);

  const sponsoredSoFar = await paymaster.spent(sponsoredAddress);
  say(`  paymaster has spent      ${ethers.formatEther(sponsoredSoFar)} ETH on it`);

  // Unmetered: no budget, no accounting, so the EntryPoint skips postOp
  // entirely. The difference is what the anti-abuse policy costs, separately
  // from what sponsorship costs.
  await (
    await paymaster.setBudgetPerAccount(ethers.MaxUint256)
  ).wait();
  const dUnmeteredNonce = await entryPoint.getNonce(sponsoredAddress, 0);
  const sponsoredUnmetered = await signOp(
    await buildOp(dUnmeteredNonce, false, {
      sender: sponsoredAddress,
      commitment: sponsoredCommitment,
      sponsored: true,
    }),
    PASSPHRASE_SPONSORED,
  );
  const { receipt: dUnReceipt } = await sendSponsored(sponsoredUnmetered.op);
  gas.add({
    arm: "D",
    operation: "handleOps",
    configuration: "steady state, unmetered (no postOp)",
    gas_used: Number(dUnReceipt!.gasUsed),
    note: "an empty paymaster context makes the EntryPoint skip postOp",
  });
  say(`  steady, unmetered        ${dUnReceipt!.gasUsed} gas`);

  // The control: arm D's account and operation without the paymaster. Arm C's
  // account would not do: the EntryPoint keeps its refunds as a deposit.
  heading("The control — the same wallet, unsponsored");
  const requiredPrefund =
    (VERIFICATION_GAS_LIMIT + CALL_GAS_LIMIT + PRE_VERIFICATION_GAS) *
    ethers.parseUnits("20", "gwei");
  say(`  prefund the EntryPoint wants  ${ethers.formatEther(requiredPrefund)} ETH`);
  say(`  the wallet holds              ${ethers.formatEther(bValue)} ETH`);
  say(`  its EntryPoint deposit        ${ethers.formatEther(await entryPoint.balanceOf(sponsoredAddress))} ETH`);

  const controlNonce = await entryPoint.getNonce(sponsoredAddress, 0);
  const control = await signOp(
    await buildOp(controlNonce, false, {
      sender: sponsoredAddress,
      commitment: sponsoredCommitment,
      sponsored: false,
    }),
    PASSPHRASE_SPONSORED,
  );
  await networkHelpers.setBalance(sponsoredAddress, bValue);

  let controlFailed = "";
  try {
    await entryPoint.handleOps([control.op], beneficiary.address, {
      gasLimit: Math.min(TX_GAS_CAP, blockGasLimit, 8_500_000),
    });
  } catch (error) {
    controlFailed = error instanceof Error ? error.message.split("\n")[0] : String(error);
  }

  if (!controlFailed) {
    throw new Error(
      "an unsponsored wallet holding only the transfer amount was expected " +
        "to fail the EntryPoint's prefund, and did not",
    );
  }
  say(`  unsponsored result            rejected: ${controlFailed}`);
  gas.add({
    arm: "C",
    operation: "handleOps",
    configuration: "steady state, wallet holds only the transfer amount",
    gas_used: 0,
    note:
      `rejected. Without a paymaster the wallet must cover the prefund itself ` +
      `(${requiredPrefund} wei at this operation's declared limits and fees), ` +
      `so someone has to send it gas before it can transact at all — which is ` +
      `the linkage arm D removes. Same wallet, same balance, same operation, ` +
      `paymaster taken away: ${controlFailed}`,
  });

  // What keeping the trust path cached costs, outside any UserOperation.
  // ERC-7562 is why these exist: validation may read only the account's own
  // storage, so the registry reaches an account only when someone syncs it.
  heading("Lifecycle — the transactions around the operations");
  const lifecycle = async (
    operation: string,
    configuration: string,
    note: string,
    send: () => Promise<any>,
  ) => {
    const receipt = await (await send()).wait();
    gas.add({ arm: "lifecycle", operation, configuration, gas_used: Number(receipt!.gasUsed), note });
    say(`  ${operation.padEnd(24)} ${receipt!.gasUsed} gas`);
  };

  // A third account of the same holder, deployed eagerly rather than from
  // initCode, as the development frontend does.
  const eagerCommitment = (await computeIdentityCommitment({
    identityValue: credential.administrativeNumber,
    identityJsonLength: identity.identityJsonLength,
    passphrase: toHex32(0xdef0n),
  })) as string;
  await lifecycle(
    "createAccount",
    "factory, called directly: deploy, sync the issuer, seed the identity",
    "the eager alternative to initCode; the same work, outside a UserOperation",
    () => factory.createAccount(eagerCommitment, credential.issuerQx, credential.issuerQy),
  );
  const eager = await ethers.getContractAt(
    "ZkEudiSmartAccount",
    await factory.getAccountAddress(eagerCommitment),
  );
  await lifecycle(
    "syncIssuer",
    "refresh an issuer an account already caches",
    "permissionless; re-reads the registry's issuer and CA records",
    () => eager.syncIssuer(credential.issuerQx, credential.issuerQy),
  );
  await lifecycle(
    "revokeTrustAnchor",
    "registry owner revokes a CA",
    "governance; reaches no account until it is synced",
    () => registry.revokeTrustAnchor(CA_ID),
  );
  await lifecycle(
    "syncTrustAnchor",
    "carry a revocation into one account",
    "permissionless; paid once per account per revocation, by anyone",
    () => eager.syncTrustAnchor(CA_ID),
  );
  // Restored, so nothing after this runs against a revoked CA.
  await (await registry.setTrustAnchor(CA_ID, credential.caQx, credential.caQy, credential.caPem)).wait();
  await (await eager.syncTrustAnchor(CA_ID)).wait();

  heading(`Timing — ${RUNS} runs`);
  const witnessMs: number[] = [];
  const proveMs: number[] = [];

  for (let run = 1; run <= RUNS; run++) {
    const hash = ethers.keccak256(ethers.toUtf8Bytes(`benchmark-${run}`));
    const nullifier = (await computeNullifier(IDENTITY_SECRET, hash)) as string;
    const params = proveParamsFor(hash, nullifier);

    let started = Date.now();
    await executeCircuit(params);
    const w = Date.now() - started;
    witnessMs.push(w);
    timing.add({ phase: "witness_generation", run, ms: w });

    started = Date.now();
    await proveIdentity(params);
    const p = Date.now() - started;
    proveMs.push(p);
    timing.add({ phase: "proof_generation", run, ms: p });

    say(`  run ${run}: witness ${w}ms, proof ${p}ms`);
  }

  if (RUNS > 0) {
    summarise("witness_generation", witnessMs);
    summarise("proof_generation", proveMs);
  }

  heading("Sizes");
  const codeSize = async (address: string) =>
    byteLength(await ethers.provider.getCode(address));

  size.add({
    artifact: "proof",
    bytes: bProved.proof.length,
    note: "UltraHonk, verifierTarget evm",
  });
  size.add({
    artifact: "signing_input",
    bytes: bProved.signingInputLength,
    note: "the SD-JWT bytes the issuer signed",
  });
  size.add({
    artifact: "bytecode_HonkVerifier",
    bytes: await codeSize(await verifier.getAddress()),
    note: `generated from the circuit; ${VERIFIER_TEMPLATE}`,
  });
  let libraryBytes = 0;
  for (const address of Object.values(verifierLibraries)) libraryBytes += await codeSize(address);
  if (libraryBytes > 0) {
    size.add({
      artifact: "bytecode_HonkVerifier_libraries",
      bytes: libraryBytes,
      note: `${Object.keys(verifierLibraries).join(", ")}: split out to fit EIP-170's 24 KiB`,
    });
  }
  size.add({
    artifact: "bytecode_ZkEudiSmartAccount",
    bytes: await codeSize(accountAddress),
    note: "arm C",
  });
  size.add({
    artifact: "bytecode_ZkEudiDirectWallet",
    bytes: await codeSize(directAddress),
    note: "arm B",
  });
  size.add({
    artifact: "bytecode_TrustAnchorRegistry",
    bytes: await codeSize(await registry.getAddress()),
    note: "shared",
  });
  size.add({
    artifact: "bytecode_ZkEudiPaymaster",
    bytes: await codeSize(paymasterAddress),
    note: "arm D, one deployment for every account of one factory",
  });

  const circuit = JSON.parse(
    fs.readFileSync("../eudi_zkp/target/eudi_zkp.json", "utf8"),
  );
  size.add({
    artifact: "circuit_bytecode_base64",
    bytes: circuit.bytecode.length,
    note: "nargo compile output",
  });

  meta.add({ key: "measured_at", value: new Date().toISOString() });
  meta.add({ key: "chain_id", value: String(chainId) });
  meta.add({ key: "node_version", value: process.version });
  // Timings mean nothing without the machine; gas does not depend on it.
  meta.add({ key: "cpu", value: `${os.cpus()[0]!.model}, ${os.cpus().length} logical cores` });
  meta.add({ key: "memory_gib", value: (os.totalmem() / 2 ** 30).toFixed(1) });
  meta.add({ key: "os", value: `${os.platform()} ${os.release()}` });
  meta.add({ key: "noir_version", value: circuit.noir_version });
  meta.add({ key: "bb_js_version", value: packageVersion("@aztec/bb.js") });
  meta.add({
    key: "prover_backend",
    value: `WebAssembly, ${os.cpus().length} threads (bb.js has no native binary here)`,
  });
  meta.add({ key: "runs", value: RUNS });
  meta.add({ key: "bundle_sizes", value: BUNDLES.join(" ") });
  meta.add({ key: "entry_point", value: "v0.8" });
  meta.add({ key: "block_gas_limit", value: blockGasLimit });
  meta.add({ key: "transaction_gas_cap", value: TX_GAS_CAP });
  meta.add({
    key: "verification_gas_limit_declared",
    value: String(VERIFICATION_GAS_LIMIT),
  });
  meta.add({
    key: "paymaster_verification_gas_limit_declared",
    value: String(PAYMASTER_VERIFICATION_GAS_LIMIT),
  });
  meta.add({
    key: "paymaster_postop_gas_limit_declared",
    value: String(PAYMASTER_POSTOP_GAS_LIMIT),
  });
  meta.add({ key: "paymaster_budget_per_account_wei", value: String(BUDGET_PER_ACCOUNT) });
  meta.add({ key: "proof_system", value: "UltraHonk (bb.js), verifierTarget evm" });
  meta.add({ key: "verifier", value: VERIFIER_TEMPLATE });
  meta.add({ key: "public_inputs", value: PUBLIC_INPUT_COUNT });
  meta.add({
    key: "credential",
    value: "synthetic, ES256, same shape as a EUDI PID",
  });

  const outDir = path.resolve(OUT_DIR);
  fs.mkdirSync(outDir, { recursive: true });
  for (const table of [gas, timing, size, bundle, meta]) {
    table.write(outDir);
  }

  heading("Written");
  say(`  ${outDir}`);
  say(`  gas.csv  timing.csv  size.csv  bundle.csv  meta.csv`);
  say(`\n  Plot with:  python benchmark/plot.py`);

  await shutdownProver();
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
