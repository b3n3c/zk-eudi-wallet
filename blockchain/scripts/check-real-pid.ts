import fs from "node:fs";
import {
  computeIdentityCommitment,
  computeNullifier,
  locateIdentity,
  locateKeyBinding,
  parseSdJwtVc,
  toHex32,
} from "@zk-eudi/proof-inputs";

import { executeCircuit, shutdownProver } from "./lib/proof.js";
import { issuerKeyFromX5c } from "./lib/chain.js";

/**
 * Runs a real EUDI PID presentation through the circuit, to confirm that a
 * real issuer's output satisfies it (the tests use a self-issued credential).
 *
 *   PRESENTATION_FILE=./presentation.txt \
 *     npx hardhat run --network localhost scripts/check-real-pid.ts
 */

const PRESENTATION_FILE = process.env.PRESENTATION_FILE ?? "./presentation.txt";

async function main() {
  if (!fs.existsSync(PRESENTATION_FILE)) {
    throw new Error(
      `No presentation at ${PRESENTATION_FILE}. The dev server writes one to ` +
        `blockchain/presentation.txt every time the frontend proves.`,
    );
  }
  const presentation = fs.readFileSync(PRESENTATION_FILE, "utf8").trim();

  const parsed = parseSdJwtVc(presentation);
  const identity = await locateIdentity({ presentation });

  const claims = parsed.disclosures.map((d) => {
    try {
      return JSON.parse(Buffer.from(d, "base64url").toString("utf8"))[1];
    } catch {
      return "?";
    }
  });

  console.log(`Presentation: ${PRESENTATION_FILE}`);
  console.log(`  issuer alg      ${parsed.header.alg}`);
  console.log(`  disclosures     ${claims.join(", ")}`);
  console.log(`  identifier      ${identity.identityValue.length} characters`);
  console.log(`  serialisation   ${identity.spaced ? "spaced" : "compact"}`);
  console.log(`  signing input   ${identity.signingInput.length} bytes`);

  const { qx, qy } = issuerKeyFromX5c((parsed.header.x5c as string[])[0]);
  console.log(`  issuer key      ${qx.slice(0, 18)}...`);

  // The circuit requires the KB-JWT nonce to be the operation hash, so the
  // captured nonce is used as the hash: this checks the credential, not a transaction.
  const keyBinding = await locateKeyBinding(parsed);
  console.log(`  holder key      ${Buffer.from(keyBinding.holderQx).toString("hex").slice(0, 16)}... (cnf)`);
  console.log(`  KB-JWT          ${keyBinding.signingInputLength} bytes, aud "${Buffer.from(keyBinding.aud).toString("utf8")}"`);
  console.log(`  sd_hash covers  ${keyBinding.presentationLength} bytes`);

  const userOpHash = `0x${keyBinding.nonce}`;
  // Stand-ins; neither reaches the chain.
  const identitySecret = toHex32(0x5ec12345n);
  const passphrase = toHex32(0xc0ffeen);

  const commitment = await computeIdentityCommitment({
    identityValue: identity.identityValue,
    identityJsonLength: identity.identityJsonLength,
    passphrase,
  });
  console.log(`  commitment      ${commitment}`);

  // Witness generation is where every assertion in main.nr fires.
  const witness = await executeCircuit({
    presentation,
    userOpHash,
    issuerQx: qx,
    issuerQy: qy,
    nullifier: await computeNullifier(identitySecret, userOpHash),
    identitySecret,
    passphrase,
  });

  console.log(`\nWitness generated: ${witness.length} entries.`);
  console.log(
    "A real EUDI PID satisfies the circuit, birth date present and unread,",
  );
  console.log("and its key-binding JWT verifies under the key the issuer bound.");

  await shutdownProver();
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
