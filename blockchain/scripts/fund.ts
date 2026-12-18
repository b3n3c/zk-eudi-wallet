import hre from "hardhat";

/**
 * Sends ETH to a wallet from the node's first pre-funded account, as a real
 * transfer, so it works on any dev chain.
 *
 *   ADDRESS=0x… npx hardhat run --network localhost scripts/fund.ts
 *   ADDRESS=0x… AMOUNT=5 npx hardhat run --network localhost scripts/fund.ts
 */

async function main() {
  const address = "0x039ecDb0d4760dC6d8cA3B720455F779F318F901";
  if (!address || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
    throw new Error(
      "Set ADDRESS to the wallet shown on the Account page.\n\n" +
      "  ADDRESS=0x… npx hardhat run --network localhost scripts/fund.ts",
    );
  }

  const amount = process.env.AMOUNT ?? "10";
  const { ethers } = await hre.network.create();
  const [funder] = await ethers.getSigners();

  const before = await ethers.provider.getBalance(address);
  const tx = await funder.sendTransaction({
    to: address,
    value: ethers.parseEther(amount),
  });
  const receipt = await tx.wait();
  const after = await ethers.provider.getBalance(address);

  console.log(`Sent ${amount} ETH to ${address}`);
  console.log(`  from    ${funder.address}`);
  console.log(`  tx      ${receipt?.hash}`);
  console.log(
    `  balance ${ethers.formatEther(before)} -> ${ethers.formatEther(after)} ETH`,
  );
  console.log("\nReload the Account page to see it.");
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
