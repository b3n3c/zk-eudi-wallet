import hre from "hardhat";

import { readDeployment } from "./lib/deployments.js";

/**
 * Deploys a holder's account ahead of its first UserOperation, at the same
 * counterfactual address. It still needs ETH to pay for operations (see `fund.ts`).
 *
 *   COMMITMENT=0x… ISSUER_QX=0x… ISSUER_QY=0x… \
 *     npx hardhat run --network localhost scripts/create-account.ts
 */

function bytes32(name: string): string {
  const value = process.env[name];
  if (!value || !/^0x[0-9a-fA-F]{64}$/.test(value)) {
    throw new Error(`Set ${name} to a 32-byte hex value (0x + 64 hex digits).`);
  }
  return value;
}

async function main() {
  const commitment = bytes32("COMMITMENT");
  const issuerQx = bytes32("ISSUER_QX");
  const issuerQy = bytes32("ISSUER_QY");

  const { ethers } = await hre.network.create();
  const { chainId } = await ethers.provider.getNetwork();
  const record = readDeployment(chainId);

  const factory = await ethers.getContractAt(
    "ZkEudiAccountFactory",
    record.accountFactory,
  );

  const address = await factory.getAccountAddress(commitment);
  console.log(`Account:  ${address} (chain ${chainId})`);

  if ((await ethers.provider.getCode(address)) !== "0x") {
    console.log("Already deployed; nothing to do.");
    return;
  }

  // Reverts if the registry has never verified a certificate for this issuer.
  const receipt = await (
    await factory.createAccount(commitment, issuerQx, issuerQy)
  ).wait();
  if (!receipt) throw new Error("createAccount produced no receipt");

  const balance = await ethers.provider.getBalance(address);
  console.log(`Deployed. tx ${receipt.hash}, gas ${receipt.gasUsed}`);
  console.log(`Balance:  ${ethers.formatEther(balance)} ETH`);
  if (balance === 0n) {
    console.log(
      "\nIt still needs ETH before it can send anything — an account pays for\n" +
        "its own UserOperations:\n" +
        `  ADDRESS=${address} npx hardhat run --network localhost scripts/fund.ts`,
    );
  }
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
