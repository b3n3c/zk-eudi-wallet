import fs from "node:fs";
import path from "node:path";
import {
  generateKeyPairSync,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
import hre from "hardhat";
import {
  computeIdentityCommitment,
  computeNullifier,
  locateExpiry,
  locateIdentity,
  publicInputsFor,
  toHex32,
} from "@zk-eudi/proof-inputs";

import { createSyntheticCredential } from "./lib/credential.js";
import { GROTH16_INPUT_COUNTS, groth16ProofFor } from "./lib/groth16.js";
import { normaliseLowS } from "./lib/p256.js";
import { encodeSignature, proveIdentity, shutdownProver } from "./lib/proof.js";
import {
  HONK_VERIFIER,
  HONK_VERIFIER_NO_ZK,
  HONK_VERIFIER_NO_ZK_OPTIMIZED,
  HONK_VERIFIER_OPTIMIZED,
  deployHonkVerifier,
} from "./lib/verifier.js";

/**
 * Prices the same ETH transfer through EntryPoint v0.8 under different
 * authorisation schemes, so only the authorisation cost differs between rows:
 *
 *   ecdsa             SimpleAccount, one secp256k1 owner key
 *   p256-native       one P-256 key, verified by the precompile at 0x100
 *   p256-solidity     the same key, verified in Solidity
 *   none              ZkEudiSmartAccount with an accept-all verifier
 *   groth16           ZkEudiSmartAccount with a Groth16 verifier (see lib/groth16.ts)
 *   ultrahonk-no-zk   ZkEudiSmartAccount with the non-ZK UltraHonk verifier
 *   ultrahonk-zk      ZkEudiSmartAccount as shipped
 *   *-optimized       both UltraHonk verifiers from barretenberg's gas-optimised template
 *
 * Also measures each verifier alone, Groth16 at 1/4/9/16 public inputs, the
 * spread across REPEATS fresh proofs, and every verifier under Prague rules
 * (before EIP-7883 tripled MODEXP prices).
 *
 * Needs the extra verifiers: `npm run gen:verifier:bench`.
 *
 *   npx hardhat run scripts/compare.ts
 */

const OUT_DIR = process.env.OUT ?? "../benchmark/results";
const REPEATS = Number(process.env.REPEATS ?? 5);

const CA_ID = "pidissuerca02_compare";
const PASSPHRASE = toHex32(0x1234n);
const IDENTITY_SECRET = toHex32(0x5678n);
const TRANSFER = 10n ** 16n; // 0.01 ETH

/** Declared limits; generous, since only gasUsed is recorded. */
const ZK_DEPLOY_VERIFICATION_GAS = 8_000_000n;
const ZK_VERIFICATION_GAS = 5_000_000n;
const KEY_VERIFICATION_GAS = 1_000_000n;
const CALL_GAS = 100_000n;
const PRE_VERIFICATION_GAS = 100_000n;

type Row = {
  scheme: string;
  operation: string;
  public_inputs: number | "";
  gas_used: number;
  gas_required: number | "";
  calldata_bytes: number | "";
  calldata_gas: number | "";
  signature_bytes: number | "";
  note: string;
};
const rows: Row[] = [];

const say = (line = "") => fs.writeSync(1, `${line}\n`);

/** EIP-2028: 4 gas per zero byte of calldata, 16 per non-zero byte. */
function calldataGas(data: string): number {
  let gas = 0;
  for (let i = 2; i < data.length; i += 2) {
    gas += data.slice(i, i + 2) === "00" ? 4 : 16;
  }
  return gas;
}

function writeCsv(file: string) {
  const columns = Object.keys(rows[0]!) as (keyof Row)[];
  const escape = (value: unknown) => {
    const text = String(value);
    return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  };
  fs.writeFileSync(
    file,
    [columns.join(","), ...rows.map((r) => columns.map((c) => escape(r[c])).join(","))].join("\n") +
      "\n",
  );
}

function p256Coordinates(publicKey: KeyObject) {
  const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
  const hex = (b64: string) => "0x" + Buffer.from(b64, "base64url").toString("hex");
  return { qx: hex(jwk.x), qy: hex(jwk.y) };
}

async function main() {
  const { ethers, networkHelpers } = await hre.network.create();
  const [deployer, beneficiary] = await ethers.getSigners();
  const recipient = ethers.Wallet.createRandom().address;

  const pack = (hi: bigint, lo: bigint) =>
    ethers.solidityPacked(["uint128", "uint128"], [hi, lo]);
  const gasFees = pack(ethers.parseUnits("1", "gwei"), ethers.parseUnits("20", "gwei"));
  const callData = new ethers.Interface([
    "function execute(address dest, uint256 value, bytes func)",
  ]).encodeFunctionData("execute", [recipient, TRANSFER, "0x"]);

  say("Setting up");
  const entryPoint = await ethers.deployContract("EntryPointLocal");
  const registry = await ethers.deployContract("TrustAnchorRegistry");
  const credential = await createSyntheticCredential();
  await (await registry.setTrustAnchor(CA_ID, credential.caQx, credential.caQy, credential.caPem)).wait();
  await (
    await registry.registerIssuer(
      "0x" + Buffer.from(credential.certificateDer, "base64").toString("hex"),
      CA_ID,
    )
  ).wait();

  const identity = await locateIdentity({ presentation: credential.presentation });
  const credentialExpiry = locateExpiry(identity).value;
  const commitment = (await computeIdentityCommitment({
    identityValue: credential.administrativeNumber,
    identityJsonLength: identity.identityJsonLength,
    passphrase: PASSPHRASE,
  })) as string;

  /** Runtime bytecode a verifier occupies, its external libraries included. */
  const codeBytes = async (addresses: string[]) => {
    let total = 0;
    for (const address of addresses) {
      total += ((await ethers.provider.getCode(address)).length - 2) / 2;
    }
    return total;
  };
  const honk = async (name: string) => {
    const { verifier, libraries } = await deployHonkVerifier(ethers, name);
    const addresses = [await verifier.getAddress(), ...Object.values(libraries)];
    return { verifier, codeBytes: await codeBytes(addresses), contracts: addresses.length };
  };
  const plain = async (name: string) => {
    const verifier = await ethers.deployContract(name);
    return { verifier, codeBytes: await codeBytes([await verifier.getAddress()]), contracts: 1 };
  };

  const verifiers: Record<string, { verifier: any; codeBytes: number; contracts: number }> = {
    "ultrahonk-zk": await honk(HONK_VERIFIER),
    "ultrahonk-zk-optimized": await honk(HONK_VERIFIER_OPTIMIZED),
    "ultrahonk-no-zk": await honk(HONK_VERIFIER_NO_ZK),
    "ultrahonk-no-zk-optimized": await honk(HONK_VERIFIER_NO_ZK_OPTIMIZED),
    groth16: await plain("Groth16Verifier9"),
    none: await plain("MockZkVerifier"),
  };

  /**
   * Sends `op` alone and checks the transfer really happened: a reverted
   * execution still lands in a block and still burns gas.
   */
  const send = async (op: any, gasLimit: number) => {
    const before = await ethers.provider.getBalance(recipient);
    const tx = await entryPoint.handleOps([op], beneficiary.address, { gasLimit });
    const receipt = await tx.wait();
    const [event] = await entryPoint.queryFilter(
      entryPoint.filters.UserOperationEvent(),
      receipt!.blockNumber,
      receipt!.blockNumber,
    );
    if (!event?.args?.success) throw new Error(`${op.sender}: the operation reverted`);
    if ((await ethers.provider.getBalance(recipient)) - before !== TRANSFER) {
      throw new Error(`${op.sender}: the transfer did not arrive`);
    }
    const data = (await ethers.provider.getTransaction(tx.hash))!.data;
    return { gasUsed: Number(receipt!.gasUsed), data };
  };

  const baseOp = (sender: string, nonce: bigint, verificationGas: bigint) => ({
    sender,
    nonce,
    initCode: "0x",
    callData,
    accountGasLimits: pack(verificationGas, CALL_GAS),
    preVerificationGas: PRE_VERIFICATION_GAS,
    gasFees,
    paymasterAndData: "0x",
    signature: "0x",
  });

  const record = (
    scheme: string,
    operation: string,
    sent: { gasUsed: number; data: string },
    signature: string,
    note: string,
    publicInputs: number | "" = "",
  ) => {
    rows.push({
      scheme,
      operation,
      public_inputs: publicInputs,
      gas_used: sent.gasUsed,
      gas_required: "",
      calldata_bytes: (sent.data.length - 2) / 2,
      calldata_gas: calldataGas(sent.data),
      signature_bytes: (signature.length - 2) / 2,
      note,
    });
    say(`  ${scheme.padEnd(26)} ${operation.padEnd(8)} ${String(sent.gasUsed).padStart(9)} gas`);
  };

  say("\nKey-based accounts");

  // SimpleAccount: the owner signs the EIP-712 userOpHash itself.
  const owner = ethers.Wallet.createRandom();
  const simpleFactory = await ethers.deployContract("SimpleAccountFactoryLocal", [
    await entryPoint.getAddress(),
  ]);
  const simpleAddress: string = await simpleFactory.getFunction("getAddress")(owner.address, 0);
  await networkHelpers.setBalance(simpleAddress, ethers.parseEther("10"));
  for (const [operation, withInitCode] of [["first", true], ["steady", false]] as const) {
    const op = baseOp(simpleAddress, await entryPoint.getNonce(simpleAddress, 0), KEY_VERIFICATION_GAS);
    if (withInitCode) {
      op.initCode = ethers.concat([
        // Not getAddress(): the factory's own getAddress(owner, salt) shadows it.
        String(simpleFactory.target),
        simpleFactory.interface.encodeFunctionData("createAccount", [owner.address, 0]),
      ]);
    }
    op.signature = owner.signingKey.sign(await entryPoint.getUserOpHash(op)).serialized;
    record(
      "ecdsa",
      operation,
      await send(op, 2_000_000),
      op.signature,
      withInitCode
        ? "deploys an ERC-1967 proxy to the shared implementation"
        : "one secp256k1 signature, ecrecover",
    );
  }

  // P-256: no factory, so the steady state only.
  const keyPair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const { qx, qy } = p256Coordinates(keyPair.publicKey);
  for (const [scheme, native] of [["p256-native", true], ["p256-solidity", false]] as const) {
    const account = await ethers.deployContract("P256Account", [
      await entryPoint.getAddress(),
      qx,
      qy,
      native,
    ]);
    const address = await account.getAddress();
    await networkHelpers.setBalance(address, ethers.parseEther("10"));
    // Deploy the account's EntryPoint deposit slot the way a first operation
    // would, so the measured one is the steady state.
    for (const operation of ["warm-up", "steady"]) {
      const op = baseOp(address, await entryPoint.getNonce(address, 0), KEY_VERIFICATION_GAS);
      const userOpHash: string = await entryPoint.getUserOpHash(op);
      const signature = normaliseLowS(
        cryptoSign("sha256", ethers.getBytes(userOpHash), {
          key: keyPair.privateKey,
          dsaEncoding: "ieee-p1363",
        }),
      );
      op.signature = ethers.AbiCoder.defaultAbiCoder().encode(
        ["bytes32", "bytes32"],
        ["0x" + signature.subarray(0, 32).toString("hex"), "0x" + signature.subarray(32).toString("hex")],
      );
      const sent = await send(op, 2_000_000);
      if (operation === "steady") {
        record(
          scheme,
          operation,
          sent,
          op.signature,
          native
            ? "one P-256 signature via the precompile at 0x100 (EIP-7951)"
            : "one P-256 signature in Solidity (OpenZeppelin P256.verifySolidity)",
        );
      }
    }
  }

  say("\nProof-based accounts (ZkEudiSmartAccount, one factory per verifier)");
  let realProof: string | undefined;
  const schemes = [
    "ultrahonk-zk",
    "ultrahonk-zk-optimized",
    "ultrahonk-no-zk",
    "ultrahonk-no-zk-optimized",
    "groth16",
    "none",
  ] as const;
  const verifyRows: { scheme: string; proof: string; inputs: string[] }[] = [];
  /** The shipped scheme's steady-state statement, which the noise probe re-proves. */
  let statement: { userOpHash: string; nullifier: string; inputs: string[] } | undefined;

  for (const scheme of schemes) {
    const factory = await ethers.deployContract("ZkEudiAccountFactory", [
      await entryPoint.getAddress(),
      await registry.getAddress(),
      await verifiers[scheme]!.verifier.getAddress(),
    ]);
    const sender: string = await factory.getAccountAddress(commitment);
    await networkHelpers.setBalance(sender, ethers.parseEther("10"));

    for (const [operation, withInitCode] of [["first", true], ["steady", false]] as const) {
      const op = baseOp(
        sender,
        await entryPoint.getNonce(sender, 0),
        withInitCode ? ZK_DEPLOY_VERIFICATION_GAS : ZK_VERIFICATION_GAS,
      );
      if (withInitCode) {
        op.initCode = ethers.concat([
          await factory.getAddress(),
          factory.interface.encodeFunctionData("createAccount", [
            commitment,
            credential.issuerQx,
            credential.issuerQy,
          ]),
        ]);
      }
      const userOpHash: string = await entryPoint.getUserOpHash(op);
      const nullifier = (await computeNullifier(IDENTITY_SECRET, userOpHash)) as string;
      const inputs = publicInputsFor({
        userOpHash,
        issuerQx: credential.issuerQx,
        issuerQy: credential.issuerQy,
        nullifier,
        identityCommitment: commitment,
        credentialExpiry,
      });

      let proof: string;
      if (scheme === "groth16") {
        proof = await groth16ProofFor(inputs, userOpHash);
      } else if (scheme === "none") {
        // Real proof bytes, so the calldata is the shipped operation's.
        proof = realProof!;
      } else {
        const proved = await proveIdentity({
          presentation: credential.presentation,
          holderKey: credential.holderKey.privateKey,
          userOpHash,
          issuerQx: credential.issuerQx,
          issuerQy: credential.issuerQy,
          nullifier,
          identitySecret: IDENTITY_SECRET,
          passphrase: PASSPHRASE,
          verifierTarget: scheme.startsWith("ultrahonk-zk") ? "evm" : "evm-no-zk",
        });
        proof = ethers.hexlify(proved.proof);
        if (scheme === "ultrahonk-zk") realProof = proof;
        if (scheme === "ultrahonk-zk" && !withInitCode) statement = { userOpHash, nullifier, inputs };
      }

      op.signature = encodeSignature({
        proof,
        issuerQx: credential.issuerQx,
        issuerQy: credential.issuerQy,
        nullifier,
        credentialExpiry,
      });
      const sent = await send(op, withInitCode ? 9_000_000 : 6_000_000);
      record(
        scheme,
        operation,
        sent,
        op.signature,
        {
          "ultrahonk-zk": "as shipped: zero-knowledge UltraHonk, keccak transcript",
          "ultrahonk-zk-optimized":
            "the shipped proof and key, verified by barretenberg's gas-optimised template",
          "ultrahonk-no-zk": "UltraHonk without zero knowledge: the proof leaks witness information",
          "ultrahonk-no-zk-optimized":
            "UltraHonk without zero knowledge, gas-optimised template",
          groth16: "Groth16 on BN254 over the same nine public inputs",
          none:
            "a verifier that accepts everything: account and EntryPoint work alone, " +
            "unless the EIP-7623 calldata floor binds, which a 10 KB proof makes it",
        }[scheme] + (withInitCode ? "; deploys the account from initCode" : ""),
        inputs.length,
      );
      if (!withInitCode && scheme !== "none") verifyRows.push({ scheme, proof, inputs });
    }
  }

  /** What verify() burns, from a receipt, and what it needs forwarded, from estimateGas. */
  const measureVerify = async (verifier: any, proof: string, inputs: string[]) => {
    const required = Number(await verifier.verify.estimateGas(proof, inputs));
    const receipt = await (
      await verifier.verify.send(proof, inputs, { gasLimit: required + 100_000 })
    ).wait();
    return { used: Number(receipt!.gasUsed), required };
  };

  /**
   * A verifier that accepted everything would be cheap too, so each one must
   * also turn down a changed public input and a changed proof byte, whether by
   * returning false or by reverting, as the optimised templates do.
   */
  const rejects = async (verifier: any, proof: string, inputs: string[]) => {
    const refused = (call: Promise<boolean>) => call.then((ok) => !ok, () => true);
    const input = [...inputs];
    input[input.length - 1] = toHex32(BigInt(input.at(-1)!) ^ 1n);
    const bytes = ethers.getBytes(proof);
    const middle = bytes.length >> 1;
    bytes[middle] = bytes[middle]! ^ 1;
    return (
      (await refused(verifier.verify(proof, input))) &&
      (await refused(verifier.verify(ethers.hexlify(bytes), inputs)))
    );
  };

  say("\nEach verifier alone");
  for (const { scheme, proof, inputs } of verifyRows) {
    const { verifier, codeBytes: size, contracts } = verifiers[scheme]!;
    if (!(await verifier.verify(proof, inputs))) throw new Error(`${scheme}: verify() said no`);
    if (!(await rejects(verifier, proof, inputs))) {
      throw new Error(`${scheme}: verify() accepted a changed input or proof`);
    }
    const { used, required } = await measureVerify(verifier, proof, inputs);
    const data = verifier.interface.encodeFunctionData("verify", [proof, inputs]);
    rows.push({
      scheme,
      operation: "verify",
      public_inputs: inputs.length,
      gas_used: used,
      gas_required: required,
      calldata_bytes: (data.length - 2) / 2,
      calldata_gas: calldataGas(data),
      signature_bytes: (proof.length - 2) / 2,
      note:
        `verify() called directly; ${size} bytes of code` +
        (contracts > 1 ? ` across ${contracts} contracts (verifier and linked libraries)` : ""),
    });
    say(
      `  ${scheme.padEnd(26)} verify ${String(used).padStart(9)} gas ` +
        `(needs ${required}), proof ${(proof.length - 2) / 2} bytes`,
    );
  }

  // The same statement, proved again and again: how far apart two proofs of
  // it land, and the two templates on identical bytes.
  say(`\n${REPEATS} proofs of one statement`);
  for (let k = 1; k <= REPEATS; k++) {
    const proved = await proveIdentity({
      presentation: credential.presentation,
      holderKey: credential.holderKey.privateKey,
      userOpHash: statement!.userOpHash,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier: statement!.nullifier,
      identitySecret: IDENTITY_SECRET,
      passphrase: PASSPHRASE,
      verifierTarget: "evm",
    });
    const proof = ethers.hexlify(proved.proof);
    const zeros = proved.proof.filter((byte) => byte === 0).length;
    const line: string[] = [];
    for (const scheme of ["ultrahonk-zk", "ultrahonk-zk-optimized"]) {
      const { verifier } = verifiers[scheme]!;
      if (!(await verifier.verify(proof, statement!.inputs))) {
        throw new Error(`${scheme}: verify() rejected proof ${k}`);
      }
      const { used, required } = await measureVerify(verifier, proof, statement!.inputs);
      const data = verifier.interface.encodeFunctionData("verify", [proof, statement!.inputs]);
      rows.push({
        scheme,
        operation: "verify-repeat",
        public_inputs: statement!.inputs.length,
        gas_used: used,
        gas_required: required,
        calldata_bytes: (data.length - 2) / 2,
        calldata_gas: calldataGas(data),
        signature_bytes: proved.proof.length,
        note: `proof ${k} of ${REPEATS} of one statement; ${zeros} zero bytes in the proof`,
      });
      line.push(`${scheme} ${used}`);
    }
    say(`  proof ${k}: ${zeros} zero bytes, ${line.join(", ")}`);
  }

  // The same proofs through the same verifiers under Prague's rules, before
  // Osaka's EIP-7883 tripled the price of MODEXP -- which the default template
  // calls once per field inversion, and the optimised one batches away.
  say("\nverify() under Prague rules, before EIP-7883");
  const prague = (await hre.network.create({ override: { hardfork: "prague" } })).ethers;
  const HONK_NAMES: Record<string, string> = {
    "ultrahonk-zk": HONK_VERIFIER,
    "ultrahonk-zk-optimized": HONK_VERIFIER_OPTIMIZED,
    "ultrahonk-no-zk": HONK_VERIFIER_NO_ZK,
    "ultrahonk-no-zk-optimized": HONK_VERIFIER_NO_ZK_OPTIMIZED,
  };
  for (const { scheme, proof, inputs } of verifyRows) {
    const verifier =
      scheme === "groth16"
        ? await prague.deployContract("Groth16Verifier9")
        : (await deployHonkVerifier(prague, HONK_NAMES[scheme]!)).verifier;
    if (!(await verifier.verify(proof, inputs))) throw new Error(`${scheme}: verify() said no under Prague`);
    const { used, required } = await measureVerify(verifier, proof, inputs);
    const data = verifier.interface.encodeFunctionData("verify", [proof, inputs]);
    rows.push({
      scheme,
      operation: "verify-prague",
      public_inputs: inputs.length,
      gas_used: used,
      gas_required: required,
      calldata_bytes: (data.length - 2) / 2,
      calldata_gas: calldataGas(data),
      signature_bytes: (proof.length - 2) / 2,
      note: "the same proof and verifier on a Prague chain, before EIP-7883 repriced MODEXP",
    });
    say(`  ${scheme.padEnd(26)} verify ${String(used).padStart(9)} gas`);
  }

  for (const n of GROTH16_INPUT_COUNTS) {
    const verifier =
      n === 9 ? verifiers.groth16!.verifier : await ethers.deployContract(`Groth16Verifier${n}`);
    const inputs = Array.from({ length: n }, (_, i) =>
      toHex32(BigInt(ethers.keccak256(ethers.toUtf8Bytes(`input:${n}:${i}`))) >> 8n),
    );
    const proof = await groth16ProofFor(inputs, `sweep:${n}`);
    if (!(await verifier.verify(proof, inputs))) throw new Error(`Groth16Verifier${n} said no`);
    const tampered = [...inputs];
    tampered[0] = toHex32(BigInt(tampered[0]!) + 1n);
    if (await verifier.verify(proof, tampered)) throw new Error(`Groth16Verifier${n} accepted a tampered input`);

    const { used, required } = await measureVerify(verifier, proof, inputs);
    const data = verifier.interface.encodeFunctionData("verify", [proof, inputs]);
    rows.push({
      scheme: "groth16",
      operation: "verify-sweep",
      public_inputs: n,
      gas_used: used,
      gas_required: required,
      calldata_bytes: (data.length - 2) / 2,
      calldata_gas: calldataGas(data),
      signature_bytes: 256,
      note: "Groth16 verify() alone at this many public inputs",
    });
    say(`  groth16 x${String(n).padEnd(9)} verify   ${String(used).padStart(9)} gas (needs ${required})`);
  }

  rows.push({
    scheme: "eoa",
    operation: "steady",
    public_inputs: "",
    gas_used: Number(
      (await (await deployer.sendTransaction({ to: recipient, value: TRANSFER })).wait())!.gasUsed,
    ),
    gas_required: "",
    calldata_bytes: 0,
    calldata_gas: 0,
    signature_bytes: 65,
    note: "a plain transfer from an externally owned account, no EntryPoint",
  });

  const outDir = path.resolve(OUT_DIR);
  fs.mkdirSync(outDir, { recursive: true });
  writeCsv(path.join(outDir, "compare.csv"));
  say(`\nWrote ${path.join(outDir, "compare.csv")}`);

  await shutdownProver();
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
