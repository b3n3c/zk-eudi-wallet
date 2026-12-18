import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "chai";
import { network } from "hardhat";
import {
  PUBLIC_INPUT_COUNT,
  PUBLIC_INPUT_INDEX,
  publicInputsFor,
  toHex32,
  witnessFor,
} from "@zk-eudi/proof-inputs";

import {
  attachKeyBinding,
  createSyntheticCredential,
} from "../scripts/lib/credential.js";

const { ethers } = await network.create();

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CIRCUIT_PATH = path.resolve(
  HERE,
  "../../eudi_zkp/target/eudi_zkp.json",
);
const VERIFIER_PATH = path.resolve(
  HERE,
  "../contracts/verifiers/HonkVerifier.sol",
);

/**
 * The public inputs as `main.nr` declares them, in verifier order. Every test
 * below checks one implementation against this list.
 */
const PUBLIC_PARAMS = [
  "user_op_hash_hi",
  "user_op_hash_lo",
  "issuer_qx_hi",
  "issuer_qx_lo",
  "issuer_qy_hi",
  "issuer_qy_lo",
  "nullifier",
  "identity_commitment",
  "credential_expiry",
];

/**
 * Distinguishable values, so a swapped pair fails by naming which one moved
 * rather than by being merely unequal. Each 32-byte value has a different high
 * half from its low half, which is what makes a limb order visible.
 */
const SENTINEL = {
  userOpHash: `0x${"a1".repeat(16)}${"a2".repeat(16)}`,
  issuerQx: `0x${"b1".repeat(16)}${"b2".repeat(16)}`,
  issuerQy: `0x${"c1".repeat(16)}${"c2".repeat(16)}`,
  nullifier: toHex32(0xd1n),
  identityCommitment: toHex32(0xd2n),
  credentialExpiry: 1893456000,
};

const hi = (value: string) => `0x${value.slice(2, 34).padStart(64, "0")}`;
const lo = (value: string) => `0x${value.slice(34).padStart(64, "0")}`;

function circuitAbi() {
  if (!fs.existsSync(CIRCUIT_PATH)) {
    throw new Error(
      `Compiled circuit not found at ${CIRCUIT_PATH}. Run \`nargo compile\` in eudi_zkp/ first.`,
    );
  }
  return JSON.parse(fs.readFileSync(CIRCUIT_PATH, "utf8")).abi as {
    parameters: { name: string; visibility: string }[];
    return_type: unknown;
  };
}

/**
 * Four implementations (circuit, prover, both wallets) must agree on the order
 * of nine public inputs. A mismatch only shows as SIG_VALIDATION_FAILED, so these
 * checks run without a proof, a verifier or an account.
 */
describe("the public-input contract", function () {
  this.timeout(2 * 60 * 1000);

  let harness: any;

  before(async function () {
    harness = await ethers.deployContract("PublicInputsHarness");
  });

  it("is nine values, everywhere that counts them", async function () {
    const abi = circuitAbi();
    const declared = abi.parameters.filter((p) => p.visibility === "public");

    expect(declared.length).to.equal(PUBLIC_INPUT_COUNT);
    expect(PUBLIC_PARAMS.length).to.equal(PUBLIC_INPUT_COUNT);
    expect(await harness.count()).to.equal(BigInt(PUBLIC_INPUT_COUNT));
  });

  it("declares them in the circuit in the order the verifier reads", function () {
    const abi = circuitAbi();
    const declared = abi.parameters
      .filter((p) => p.visibility === "public")
      .map((p) => p.name);

    expect(declared).to.deep.equal(PUBLIC_PARAMS);

    // Noir publishes a return value after the declared inputs, so one would
    // add public inputs that no parameter above names.
    expect(abi.return_type).to.equal(null);
  });

  it("puts each value at the index the circuit names", function () {
    const inputs = publicInputsFor(SENTINEL);

    expect(inputs).to.have.lengthOf(PUBLIC_INPUT_COUNT);
    expect(inputs[0]).to.equal(hi(SENTINEL.userOpHash));
    expect(inputs[1]).to.equal(lo(SENTINEL.userOpHash));
    expect(inputs[2]).to.equal(hi(SENTINEL.issuerQx));
    expect(inputs[3]).to.equal(lo(SENTINEL.issuerQx));
    expect(inputs[4]).to.equal(hi(SENTINEL.issuerQy));
    expect(inputs[5]).to.equal(lo(SENTINEL.issuerQy));
    expect(inputs[6]).to.equal(SENTINEL.nullifier);
    expect(inputs[7]).to.equal(SENTINEL.identityCommitment);
    expect(inputs[8]).to.equal(toHex32(SENTINEL.credentialExpiry));
  });

  it("names each slot where the value actually lands", function () {
    const inputs = publicInputsFor(SENTINEL);

    // Everything that talks *about* the layout reads PUBLIC_INPUT_INDEX rather
    // than restating it; this is what keeps that map honest.
    for (const [key, slots] of Object.entries(PUBLIC_INPUT_INDEX)) {
      const value = SENTINEL[key as keyof typeof SENTINEL];
      const expected =
        slots.length === 2
          ? [hi(value as string), lo(value as string)]
          : [toHex32(value)];

      expect(
        slots.map((at) => inputs[at]),
        `PUBLIC_INPUT_INDEX.${key} points at the wrong slot`,
      ).to.deep.equal(expected);
    }

    expect(
      Object.values(PUBLIC_INPUT_INDEX).flat().sort((a, b) => a - b),
    ).to.deep.equal([...Array(PUBLIC_INPUT_COUNT).keys()]);
  });

  it("agrees between the prover and the wallets", async function () {
    const fromSolidity: string[] = Array.from(
      await harness.layout(
        SENTINEL.userOpHash,
        SENTINEL.issuerQx,
        SENTINEL.issuerQy,
        SENTINEL.nullifier,
        SENTINEL.identityCommitment,
        SENTINEL.credentialExpiry,
      ),
    );

    // Both wallets route through this same library, so one comparison covers
    // ZkEudiSmartAccount and ZkEudiDirectWallet at once.
    expect(fromSolidity.map((v) => v.toLowerCase())).to.deep.equal(
      publicInputsFor(SENTINEL),
    );
  });

  it("splits a bytes32 into limbs the same way on both sides", async function () {
    const [solHi, solLo] = await harness.splitLimbs(SENTINEL.userOpHash);
    expect(solHi.toLowerCase()).to.equal(hi(SENTINEL.userOpHash));
    expect(solLo.toLowerCase()).to.equal(lo(SENTINEL.userOpHash));
  });

  it("matches the arity the generated verifier was built for", function () {
    if (!fs.existsSync(VERIFIER_PATH)) {
      this.skip();
    }
    const source = fs.readFileSync(VERIFIER_PATH, "utf8");
    const read = (name: string) => {
      const found = source.match(
        new RegExp(`uint256 constant ${name} = (\\d+)`),
      );
      expect(found, `${name} not found in the generated verifier`).to.not.be
        .null;
      return Number(found![1]);
    };

    // The pairing points ride along in the proof's public inputs but are not
    // part of the statement, which is why the account passes nine.
    expect(read("NUMBER_OF_PUBLIC_INPUTS") - read("PAIRING_POINTS_SIZE")).to.equal(
      PUBLIC_INPUT_COUNT,
    );
  });

  /**
   * The circuit's other interface: the parameters `witnessFor` fills in. A renamed
   * or reordered field would otherwise surface only as an opaque witness failure.
   */
  it("fills in exactly the parameters the circuit declares", async function () {
    const credential = await createSyntheticCredential();
    const userOpHash = toHex32(0x1234n);

    const { inputs } = await witnessFor({
      presentation: attachKeyBinding({
        presentation: credential.presentation,
        holderKey: credential.holderKey.privateKey,
        nonce: userOpHash.slice(2),
      }),
      userOpHash,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier: toHex32(0x99n),
      identitySecret: toHex32(0x42n),
      passphrase: toHex32(0xc0ffeen),
    });

    const declared = circuitAbi()
      .parameters.map((p) => p.name)
      .sort();

    expect(Object.keys(inputs).sort()).to.deep.equal(declared);
  });
});
