import fs from "node:fs";
import hre from "hardhat";
import {
  computeIdentityCommitment,
  computeNullifier,
  locateIdentity,
  locateKeyBinding,
  parseSdJwtVc,
  passphraseToField,
  publicInputsFor,
  toHex32,
} from "@zk-eudi/proof-inputs";

import { proveIdentity, shutdownProver } from "./lib/proof.js";
import { issuerKeyFromX5c } from "./lib/chain.js";
import { readDeployment } from "./lib/deployments.js";
import { HONK_VERIFIER } from "./lib/verifier.js";

/**
 * End-to-end demo on one real credential: derives the address a captured EUDI
 * wallet presentation opens, proves it, and verifies the proof on chain.
 *
 *   PRESENTATION_FILE=./presentation.txt \
 *     npx hardhat run --network localhost scripts/demo-real-pid.ts
 */

const PRESENTATION_FILE = process.env.PRESENTATION_FILE ?? "./presentation.txt";

function heading(text: string) {
  console.log(`\n${text}\n${"-".repeat(text.length)}`);
}

async function main() {
  const presentation = fs.readFileSync(PRESENTATION_FILE, "utf8").trim();
  const parsed = parseSdJwtVc(presentation);
  const identity = await locateIdentity({ presentation });
  const { qx, qy } = issuerKeyFromX5c((parsed.header.x5c as string[])[0]);

  const { ethers } = await hre.network.create();
  const { chainId } = await ethers.provider.getNetwork();
  const record = readDeployment(chainId);

  heading("1. The credential");
  const claims = parsed.disclosures.map((d) =>
    JSON.parse(Buffer.from(d, "base64url").toString("utf8")),
  );
  console.log(`  issuer            ${parsed.payload.iss}`);
  console.log(`  vct               ${parsed.payload.vct}`);
  console.log(`  alg               ${parsed.header.alg}`);
  console.log(`  signed bytes      ${identity.signingInput.length}`);
  console.log(`  _sd digests       ${(parsed.payload._sd as string[]).length}`);
  for (const [salt, name] of claims) {
    const used = name === "personal_administrative_number";
    console.log(
      `    disclosed: ${name}${used ? "   <- the only one the circuit reads" : ""}`,
    );
    if (used) console.log(`      salt            ${salt}`);
  }
  console.log(`  issuer key qx     ${qx}`);

  heading("2. The address, derived");

  const started0 = Date.now();
  const passphrase = await passphraseToField(
    process.env.PASSPHRASE ?? "correct horse battery staple",
    identity.identityValue,
  );
  console.log(
    `  Argon2id          ${Date.now() - started0}ms  (19 MiB, t=2, p=1, salted with the identifier)`,
  );
  const identitySecret = toHex32(0x5ec12345n);
  const commitment = await computeIdentityCommitment({
    identityValue: identity.identityValue,
    identityJsonLength: identity.identityJsonLength,
    passphrase,
  });
  const factory = await ethers.getContractAt(
    "ZkEudiAccountFactory",
    record.accountFactory,
  );
  const address = await factory.getAccountAddress(commitment);
  console.log(`  Poseidon2(identity, ${identity.identityJsonLength}, passphrase)`);
  console.log(`    = ${commitment}`);
  console.log(`  CREATE2 salt      the commitment itself`);
  console.log(`  account address   ${address}`);

  heading("3. The proof");
  // The circuit requires the KB-JWT nonce to be the operation hash, so the captured nonce is used as it.
  const userOpHash = `0x${(await locateKeyBinding(parsed)).nonce}`;
  const nullifier = await computeNullifier(identitySecret, userOpHash);
  const started = Date.now();
  const { proof, credentialExpiry } = await proveIdentity({
    presentation,
    userOpHash,
    issuerQx: qx,
    issuerQy: qy,
    nullifier,
    identitySecret,
    passphrase,
  });
  console.log(`  proving time      ${((Date.now() - started) / 1000).toFixed(1)}s`);
  console.log(`  proof size        ${proof.length} bytes`);
  console.log(`  nullifier         ${nullifier}`);
  console.log(
    `  credential expiry ${credentialExpiry} (${new Date(credentialExpiry * 1000).toISOString()})`,
  );

  heading("4. What the chain sees");
  const publicInputs = publicInputsFor({
    userOpHash,
    issuerQx: qx,
    issuerQy: qy,
    nullifier,
    identityCommitment: commitment,
    credentialExpiry,
  });
  console.log(`  public inputs     ${publicInputs.length}`);
  for (const value of publicInputs) console.log(`    ${value}`);
  console.log(`\n  Nothing above names a person.`);

  const verifier = await ethers.getContractAt(HONK_VERIFIER, record.zkVerifier);
  const ok = await verifier.verify.staticCall(proof, publicInputs);
  const gas = await verifier.verify.estimateGas(proof, publicInputs);
  console.log(`\n  HonkVerifier.verify -> ${ok}   (${gas} gas)`);

  await shutdownProver();
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
