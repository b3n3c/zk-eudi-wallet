import fs from "node:fs";
import hre from "hardhat";
import { parseSdJwtVc } from "@zk-eudi/proof-inputs";

import { findSigningAuthority, toPem } from "./lib/chain.js";
import { readDeployment } from "./lib/deployments.js";

/**
 * Presents a credential issuer's certificate to the permissionless registry,
 * after working out locally which trusted CA signed it. `hardhat run` forwards
 * no arguments, so input comes from the environment:
 *
 *   PRESENTATION=<the ~-separated SD-JWT VC from the wallet>
 *   PRESENTATION_FILE=<path to a file containing it>
 *   X5C=<base64 DER certificate, if you have it on its own>
 *   CA_ID=<which authority to check it against; default: whichever pem/ matches>
 *   ACCOUNT=<a deployed smart account to sync the result into>
 *
 *   PRESENTATION_FILE=./presentation.txt \
 *     npx hardhat run --network localhost scripts/register-issuer.ts
 */

const PEM_DIR = process.env.PEM_DIR ?? "./pem";

function certificateBase64(): string {
  if (process.env.X5C) return process.env.X5C.replace(/\s+/g, "");

  const presentation =
    process.env.PRESENTATION ??
    (process.env.PRESENTATION_FILE
      ? fs.readFileSync(process.env.PRESENTATION_FILE, "utf8")
      : undefined);

  if (!presentation) {
    throw new Error(
      "Nothing to read. Set one of:\n" +
        "  PRESENTATION=<sd-jwt vc from the wallet>\n" +
        "  PRESENTATION_FILE=<path to a file containing it>\n" +
        "  X5C=<base64 DER certificate>",
    );
  }

  const { header } = parseSdJwtVc(presentation.trim());
  const x5c = header.x5c;
  if (!Array.isArray(x5c) || x5c.length === 0) {
    throw new Error(
      "the credential's header carries no x5c, so there is no certificate to " +
        "present — the registry has nothing to verify without one",
    );
  }
  return (x5c[0] as string).replace(/\s+/g, "");
}

async function main() {
  const base64 = certificateBase64();
  const der = "0x" + Buffer.from(base64, "base64").toString("hex");
  const chain = findSigningAuthority(toPem(base64), PEM_DIR);

  console.log(`Certificate: ${chain.leafSubject}`);
  console.log(`  issuer     ${chain.leafIssuer}`);
  console.log(`  signed     ${chain.signatureAlgorithm}`);
  console.log(`  valid      ${chain.notBefore} .. ${chain.notAfter}`);

  const caCertId = process.env.CA_ID ?? chain.caCertId;
  if (!caCertId) {
    throw new Error(
      `No certification authority in ${PEM_DIR} signed this certificate.\n\n` +
        `  It was issued by ${chain.leafIssuer}.\n` +
        `  Add that CA's certificate to ${PEM_DIR} and redeploy, or name one\n` +
        `  explicitly with CA_ID=<certId> and let the chain reject it.`,
    );
  }
  console.log(`  authority  ${caCertId}`);

  const { ethers } = await hre.network.create();
  const { chainId } = await ethers.provider.getNetwork();
  const record = readDeployment(chainId);

  const registry = await ethers.getContractAt(
    "TrustAnchorRegistry",
    record.trustAnchorRegistry,
  );

  console.log(`\nRegistry: ${record.trustAnchorRegistry} (chain ${chainId})`);

  const receipt = await (await registry.registerIssuer(der, caCertId)).wait();
  if (!receipt) throw new Error("registerIssuer produced no receipt");

  const event = receipt.logs
    .map((log: any) => {
      try {
        return registry.interface.parseLog(log);
      } catch {
        return null;
      }
    })
    .find((parsed: any) => parsed?.name === "IssuerRegistered");
  if (!event) throw new Error("no IssuerRegistered event in the receipt");

  const qx: string = event.args.qx;
  const qy: string = event.args.qy;

  console.log(`\nVerified on-chain and registered.`);
  console.log(`  qx      ${qx}`);
  console.log(`  qy      ${qy}`);
  console.log(`  gas     ${receipt.gasUsed}`);

  // A counterfactual account picks this up from the factory when deployed.
  // One that already exists has to be told.
  const accountAddress = process.env.ACCOUNT ?? record.demoAccount;
  if (accountAddress && (await ethers.provider.getCode(accountAddress)) !== "0x") {
    const account = await ethers.getContractAt(
      "ZkEudiSmartAccount",
      accountAddress,
    );
    await (await account.syncTrustAnchor(caCertId)).wait();
    await (await account.syncIssuer(qx, qy)).wait();
    console.log(`  synced into the account at ${accountAddress}`);
  }
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
