import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { groth16VerifierSource } from "./lib/groth16.js";

/**
 * Writes the Groth16 baseline verifiers `compare.ts` prices against.
 *
 * Deterministic: the setup comes from a fixed seed in `lib/groth16.ts`, so
 * rerunning this reproduces the committed contract byte for byte.
 *
 *   npx hardhat run scripts/generate-groth16-baseline.ts
 */

const OUT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../contracts/test/Groth16Verifier.sol",
);

fs.writeFileSync(OUT, await groth16VerifierSource());
console.log(`Wrote ${OUT}`);
