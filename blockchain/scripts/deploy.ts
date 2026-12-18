import hre from "hardhat";
import fs from "node:fs";

import { loadTrustAnchors } from "./lib/trustAnchors.js";
import { deployHonkVerifier } from "./lib/verifier.js";
import { DEPLOYMENTS_DIR, deploymentPath } from "./lib/deployments.js";

/**
 * Full deployment of the ZK-EUDI stack:
 *
 *   TrustAnchorRegistry  <- QTSP P-256 keys extracted from ./pem/*.pem
 *   HonkVerifier         <- generated from the Noir circuit (scripts/generate-verifier.mjs)
 *   ZkEudiAccountFactory <- CREATE2 factory referenced by UserOperation.initCode
 *   ZkEudiPaymaster      <- pays for those accounts, so no one has to fund one
 *   ZkEudiSmartAccount   <- one demo account, so the address exists for manual testing
 *
 * Run:
 *   npx hardhat run scripts/deploy.ts
 *   npx hardhat run --network sepolia scripts/deploy.ts
 */

/** Canonical ERC-4337 v0.8 EntryPoint singleton (same address on every chain). */
const ENTRY_POINT_V08 = "0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108";

const PEM_DIR = "./pem";

/**
 * Dev-only bundler EOA. The private key is in `scripts/dev-stack.mjs` and is
 * published in this repository; it must never hold value on a public network.
 */
const BUNDLER_EOA = "0xfd40977d68dbF38FC94aE7ce1311E7A24241aE68";
const BUNDLER_FUNDING = 10n ** 19n; // 10 ETH

/** Stake the factory posts with the EntryPoint so bundlers accept its initCode. */
const FACTORY_STAKE = 10n ** 17n; // 0.1 ETH
const FACTORY_UNSTAKE_DELAY_SEC = 86_400;

/** Paymaster stake: it reads its own `spent` mapping during validation (ERC-7562 STO-031). */
const PAYMASTER_STAKE = 10n ** 17n; // 0.1 ETH

/** Paymaster deposit that pays for operations (local chains only). */
const PAYMASTER_DEPOSIT = 10n ** 19n; // 10 ETH

/** Lifetime gas one account may spend; raising it refills every account. */
const PAYMASTER_BUDGET_PER_ACCOUNT = 10n ** 18n; // 1 ETH

/** Salt for the demo account. Real accounts derive this from the user's secret. */
const DEMO_ACCOUNT_SALT =
  "0x0000000000000000000000000000000000000000000000000000000000000001";

async function main() {
  const connection = await hre.network.create();
  const { ethers } = connection;

  const [deployer] = await ethers.getSigners();
  const { chainId } = await ethers.provider.getNetwork();
  const isLocalChain = chainId === 31337n;

  console.log(`Network:  chainId ${chainId}`);
  console.log(`Deployer: ${deployer.address}`);
  console.log(
    `Balance:  ${ethers.formatEther(await ethers.provider.getBalance(deployer.address))} ETH\n`,
  );

  const entryPointAddress = ENTRY_POINT_V08;
  await installEntryPoint(ethers);

  // A bundler pays for handleOps out of its own pocket.
  if (isLocalChain) {
    const funding = await deployer.sendTransaction({
      to: BUNDLER_EOA,
      value: BUNDLER_FUNDING,
    });
    await funding.wait();
    console.log(
      `  Bundler EOA:            ${BUNDLER_EOA} (${ethers.formatEther(BUNDLER_FUNDING)} ETH)`,
    );
  }

  const anchors = loadTrustAnchors(PEM_DIR);
  if (anchors.length === 0) {
    throw new Error(`No .pem files found in ${PEM_DIR}`);
  }

  const registry = await ethers.deployContract("TrustAnchorRegistry");
  await registry.waitForDeployment();
  const registryAddress = await registry.getAddress();
  console.log(`\n  TrustAnchorRegistry:   ${registryAddress}`);

  for (const anchor of anchors) {
    const tx = await registry.setTrustAnchor(
      anchor.certId,
      anchor.qx,
      anchor.qy,
      anchor.pem,
    );
    await tx.wait();
    console.log(`    + ${anchor.certId.padEnd(20)} ${anchor.subject}`);
  }

  // HonkVerifier.sol is generated and not committed: fall back to the mock on
  // simulated chains, and refuse to deploy a mock anywhere else.
  let verifierName = "HonkVerifier";
  let verifierIsMock = false;

  try {
    await hre.artifacts.readArtifact(
      "contracts/verifiers/HonkVerifier.sol:HonkVerifier",
    );
  } catch {
    if (!isLocalChain) {
      throw new Error(
        "HonkVerifier artifact not found. Run `npm run gen:verifier` (which " +
          "regenerates contracts/verifiers/HonkVerifier.sol from the compiled " +
          "Noir circuit) before deploying to a public network.",
      );
    }
    verifierName = "MockZkVerifier";
    verifierIsMock = true;
  }

  const verifier = verifierIsMock
    ? await ethers.deployContract(verifierName)
    : (await deployHonkVerifier(ethers)).verifier;
  await verifier.waitForDeployment();
  const verifierAddress = await verifier.getAddress();
  console.log(`  ${verifierName}:${" ".repeat(Math.max(1, 23 - verifierName.length))}${verifierAddress}`);
  if (verifierIsMock) {
    console.warn("    WARNING: MockZkVerifier accepts every proof. Local use only.");
  }

  const factory = await ethers.deployContract("ZkEudiAccountFactory", [
    entryPointAddress,
    registryAddress,
    verifierAddress,
  ]);
  await factory.waitForDeployment();
  const factoryAddress = await factory.getAddress();
  console.log(`  ZkEudiAccountFactory:  ${factoryAddress}`);

  // The factory reads the registry while seeding a new account, which
  // ERC-7562 only permits for a staked factory.
  const stakeTx = await factory.addStake(FACTORY_UNSTAKE_DELAY_SEC, {
    value: FACTORY_STAKE,
  });
  await stakeTx.wait();
  console.log(
    `    staked ${ethers.formatEther(FACTORY_STAKE)} ETH, ` +
      `${FACTORY_UNSTAKE_DELAY_SEC}s unstake delay`,
  );

  // Deployed everywhere, but funded only on local chains: a deposit is real money.
  const paymaster = await ethers.deployContract("ZkEudiPaymaster", [
    entryPointAddress,
    factoryAddress,
  ]);
  await paymaster.waitForDeployment();
  const paymasterAddress = await paymaster.getAddress();
  console.log(`  ZkEudiPaymaster:       ${paymasterAddress}`);

  let paymasterFunded = false;
  if (isLocalChain) {
    await (await paymaster.deposit({ value: PAYMASTER_DEPOSIT })).wait();
    await (
      await paymaster.addStake(FACTORY_UNSTAKE_DELAY_SEC, {
        value: PAYMASTER_STAKE,
      })
    ).wait();
    await (
      await paymaster.setBudgetPerAccount(PAYMASTER_BUDGET_PER_ACCOUNT)
    ).wait();
    paymasterFunded = true;

    console.log(
      `    deposited ${ethers.formatEther(PAYMASTER_DEPOSIT)} ETH, ` +
        `staked ${ethers.formatEther(PAYMASTER_STAKE)} ETH, ` +
        `${ethers.formatEther(PAYMASTER_BUDGET_PER_ACCOUNT)} ETH per account`,
    );
  } else {
    console.warn(
      `\n  WARNING: ${paymasterAddress} is deployed but empty.\n` +
        `  It sponsors nothing until its owner calls deposit(), addStake() and\n` +
        `  setBudgetPerAccount() — the budget starts at zero deliberately, so a\n` +
        `  paymaster nobody has configured cannot be drained. The frontend is\n` +
        `  told about it only once it is funded, and self-funds until then.\n`,
    );
  }

  // A demo account, deployed eagerly so there is a concrete address to fund.
  // No issuer is passed: one becomes known only via `registry.registerIssuer`.
  const demoAccountAddress: string =
    await factory.getAccountAddress(DEMO_ACCOUNT_SALT);
  const demoIssuerId = anchors[0]!.certId;

  const createTx = await factory.createAccount(
    DEMO_ACCOUNT_SALT,
    ethers.ZeroHash,
    ethers.ZeroHash,
  );
  await createTx.wait();

  if ((await ethers.provider.getCode(demoAccountAddress)) === "0x") {
    throw new Error(
      `factory.getAddress(salt) returned ${demoAccountAddress} but createAccount ` +
        `deployed somewhere else`,
    );
  }
  console.log(
    `  ZkEudiSmartAccount:    ${demoAccountAddress} (salt ${DEMO_ACCOUNT_SALT}, issuer ${demoIssuerId})`,
  );

  const record = {
    chainId: Number(chainId),
    deployedAt: new Date().toISOString(),
    deployer: deployer.address,
    entryPoint: entryPointAddress,
    trustAnchorRegistry: registryAddress,
    zkVerifier: verifierAddress,
    zkVerifierIsMock: verifierIsMock,
    accountFactory: factoryAddress,
    paymaster: paymasterAddress,
    // The frontend sponsors only when this is true; an empty paymaster would
    // fail every operation with AA31 rather than falling back to self-funding.
    paymasterFunded,
    demoAccount: demoAccountAddress,
    demoAccountSalt: DEMO_ACCOUNT_SALT,
    demoAccountIssuerId: demoIssuerId,
    bundlerEoa: isLocalChain ? BUNDLER_EOA : null,
    trustAnchors: anchors.map(({ certId, qx, qy, subject }) => ({
      certId,
      qx,
      qy,
      subject,
    })),
  };

  fs.mkdirSync(DEPLOYMENTS_DIR, { recursive: true });
  const outFile = deploymentPath(chainId);
  fs.writeFileSync(outFile, JSON.stringify(record, null, 2) + "\n");

  console.log(`\nWrote ${outFile}`);
  console.log(`${anchors.length} trust anchors registered.`);
}

/**
 * Installs the EntryPoint and its SenderCreator at their canonical addresses on
 * a simulated chain, where bundlers and viem expect them: a copy is deployed and
 * its runtime code moved with `hardhat_setCode`.
 *
 * Each holds the other's address as an immutable, which lives in runtime code,
 * so both are rebound in the bytecode first. Otherwise every UserOperation with
 * `initCode` fails with AA97.
 */
async function installEntryPoint(ethers: any): Promise<void> {
  if ((await ethers.provider.getCode(ENTRY_POINT_V08)) !== "0x") {
    console.log(`  EntryPoint (canonical): ${ENTRY_POINT_V08}`);
    return;
  }

  console.log("No EntryPoint at the canonical address, installing one...");

  const staged = await ethers.deployContract("EntryPointLocal");
  await staged.waitForDeployment();
  const stagedAddress = await staged.getAddress();

  // Each EntryPoint's constructor creates exactly one SenderCreator, so both
  // addresses follow from CREATE(entryPoint, 1).
  const stagedSenderCreator = ethers.getCreateAddress({
    from: stagedAddress,
    nonce: 1,
  });
  const senderCreator = ethers.getCreateAddress({
    from: ENTRY_POINT_V08,
    nonce: 1,
  });

  const entryPointCode = rebindImmutable(
    await ethers.provider.getCode(stagedAddress),
    stagedSenderCreator,
    senderCreator,
    "EntryPoint's SenderCreator",
  );
  const senderCreatorCode = rebindImmutable(
    await ethers.provider.getCode(stagedSenderCreator),
    stagedAddress,
    ENTRY_POINT_V08,
    "SenderCreator's EntryPoint",
  );

  try {
    await ethers.provider.send("hardhat_setCode", [
      ENTRY_POINT_V08,
      entryPointCode,
    ]);
    await ethers.provider.send("hardhat_setCode", [
      senderCreator,
      senderCreatorCode,
    ]);
  } catch (error) {
    throw new Error(
      `This chain has no EntryPoint at ${ENTRY_POINT_V08} and does not support ` +
        `hardhat_setCode, so one cannot be installed. On a public network, ` +
        `deploy against a chain where the canonical singleton already exists. ` +
        `(${error instanceof Error ? error.message : String(error)})`,
    );
  }

  console.log(`  EntryPoint (installed): ${ENTRY_POINT_V08}`);
  console.log(`    staged at ${stagedAddress}, runtime code copied into place`);
  console.log(`    SenderCreator:        ${senderCreator} (rebound)`);
}

/**
 * Replaces an address baked into runtime code as an immutable. Works on bytes so
 * a match cannot straddle a nibble, and throws if the address is not found.
 */
function rebindImmutable(
  code: string,
  from: string,
  to: string,
  what: string,
): string {
  const bytes = Buffer.from(code.slice(2), "hex");
  const needle = Buffer.from(from.slice(2), "hex");
  const replacement = Buffer.from(to.slice(2), "hex");

  let occurrences = 0;
  for (let at = bytes.indexOf(needle); at !== -1; at = bytes.indexOf(needle, at + 20)) {
    replacement.copy(bytes, at);
    occurrences++;
  }

  if (occurrences === 0) {
    throw new Error(
      `Could not rebind ${what}: ${from} does not appear in the ${bytes.length} ` +
        `bytes of runtime code, so the immutable is not where this expects it. ` +
        `Relocating the EntryPoint without it would leave initCode operations ` +
        `failing with "AA97 should call from EntryPoint".`,
    );
  }

  return "0x" + bytes.toString("hex");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
