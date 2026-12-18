import hre from "hardhat";

/** Fully qualified, because bb names every Solidity verifier it generates
 * `HonkVerifier`, and a bare name stops resolving as soon as a second one sits
 * in `contracts/verifiers/`. */
export const HONK_VERIFIER = "contracts/verifiers/HonkVerifier.sol:HonkVerifier";

/** The alternatives scripts/compare.ts measures the shipped verifier against
 * (npm run gen:verifier:bench). The wallet deploys none of them. */
export const HONK_VERIFIER_NO_ZK =
  "contracts/verifiers/HonkVerifierNoZk.sol:HonkVerifier";
export const HONK_VERIFIER_OPTIMIZED =
  "contracts/verifiers/HonkVerifierOptimized.sol:HonkVerifier";
export const HONK_VERIFIER_NO_ZK_OPTIMIZED =
  "contracts/verifiers/HonkVerifierNoZkOptimized.sol:HonkVerifier";

/**
 * Deploys the Noir-generated HonkVerifier.
 *
 * bb splits the verifier across external libraries to fit under the 24 KiB
 * contract limit. They are read off the artifact's `linkReferences` rather
 * than hard-coded, because their names change when bb does.
 */
export async function deployHonkVerifier(ethers: any, name = HONK_VERIFIER) {
  const artifact = await hre.artifacts.readArtifact(name);

  const libraries: Record<string, string> = {};
  for (const [file, perFile] of Object.entries(artifact.linkReferences ?? {})) {
    const source = file.replace(/^project\//, "");
    for (const name of Object.keys(perFile)) {
      const library = await ethers.deployContract(`${source}:${name}`);
      await library.waitForDeployment();
      libraries[name] = await library.getAddress();
    }
  }

  const verifier = await ethers.deployContract(name, [], {
    libraries,
  });
  await verifier.waitForDeployment();

  return { verifier, libraries };
}
