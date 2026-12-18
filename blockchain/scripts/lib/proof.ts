import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { KeyObject } from "node:crypto";

import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import { AbiCoder } from "ethers";
import {
  parseSdJwtVc,
  toHex32,
  witnessFor,
  type FieldLike,
} from "@zk-eudi/proof-inputs";

import { attachKeyBinding } from "./credential.js";

const CIRCUIT_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../eudi_zkp/target/eudi_zkp.json",
);

/** ABI layout of `ZkEudiSmartAccount`'s `userOp.signature` field. */
const SIGNATURE_ABI = ["bytes", "bytes32", "bytes32", "bytes32", "uint48"];

let prover:
  | Promise<{ noir: Noir; backend: UltraHonkBackend; api: Barretenberg }>
  | undefined;

async function getProver() {
  prover ??= (async () => {
    if (!fs.existsSync(CIRCUIT_PATH)) {
      throw new Error(
        `Compiled circuit not found at ${CIRCUIT_PATH}. Run \`nargo compile\` in eudi_zkp/ first.`,
      );
    }
    const circuit = JSON.parse(
      fs.readFileSync(CIRCUIT_PATH, "utf8"),
    ) as CompiledCircuit;
    const api = await Barretenberg.new();
    return {
      noir: new Noir(circuit),
      backend: new UltraHonkBackend(circuit.bytecode, api),
      api,
    };
  })();
  return prover;
}

/** Releases the barretenberg worker so the process can exit. */
export async function shutdownProver() {
  if (!prover) return;
  const { api } = await prover;
  await api.destroy();
  prover = undefined;
}

export interface ProveParams {
  /** SD-JWT VC presentation from the wallet. */
  presentation: string;
  userOpHash: FieldLike;
  issuerQx: string;
  issuerQy: string;
  nullifier: FieldLike;
  identitySecret: FieldLike;
  /** The holder's secret, which makes the account address unguessable. */
  passphrase: FieldLike;
  /**
   * The wallet key to key-bind with, when `presentation` carries no KB-JWT: a
   * synthetic presentation cannot, because its nonce is this operation's hash.
   */
  holderKey?: KeyObject;
  /**
   * Which Solidity verifier the proof is for. "evm-no-zk" exists only for the
   * benchmark's comparison: its proofs leak information about the witness.
   */
  verifierTarget?: "evm" | "evm-no-zk";
}

/**
 * Runs the circuit without proving: every `main.nr` assertion fires during
 * witness generation, in about a second instead of fifteen.
 */
export async function executeCircuit(params: ProveParams) {
  const { noir } = await getProver();
  const { inputs } = await buildWitness(params);
  const { witness } = await noir.execute(inputs as never);
  return witness;
}

/** The presentation as a wallet would have returned it for *this* operation. */
function withKeyBinding(params: ProveParams): string {
  if (parseSdJwtVc(params.presentation).keyBindingJwt) {
    return params.presentation;
  }
  if (!params.holderKey) {
    throw new Error(
      "this presentation has no key-binding JWT and no holderKey was supplied, " +
        "so there is nothing to prove the wallet holding the credential is the " +
        "one presenting it. Pass `holderKey: credential.holderKey.privateKey`.",
    );
  }
  return attachKeyBinding({
    presentation: params.presentation,
    holderKey: params.holderKey,
    nonce: toHex32(params.userOpHash).slice(2),
  });
}

/** The witness for this operation, over a presentation that carries a KB-JWT. */
async function buildWitness(params: ProveParams) {
  return witnessFor({
    presentation: withKeyBinding(params),
    userOpHash: params.userOpHash,
    issuerQx: params.issuerQx,
    issuerQy: params.issuerQy,
    nullifier: params.nullifier,
    identitySecret: params.identitySecret,
    passphrase: params.passphrase,
  });
}

/**
 * Generates the proof that stands in for a signature.
 *
 * `verifierTarget: "evm"` picks the keccak-transcript ZK Honk flavour, the same
 * one `scripts/generate-verifier.mjs` bakes into HonkVerifier.sol. Any other
 * target yields a valid proof that the on-chain verifier rejects.
 */
export async function proveIdentity(params: ProveParams) {
  const { noir, backend } = await getProver();

  const { inputs, credentialExpiry, signedBytes } = await buildWitness(params);

  // Witness generation is where a bad credential fails; proving is the slow part.
  const { witness } = await noir.execute(inputs as never);

  return {
    ...(await backend.generateProof(witness, {
      verifierTarget: params.verifierTarget ?? "evm",
    })),
    credentialExpiry,
    signingInputLength: signedBytes.signingInput.length,
  };
}

/** ABI-encodes a proof and its companions into `userOp.signature`. */
export function encodeSignature(params: {
  proof: Uint8Array | string;
  issuerQx: string;
  issuerQy: string;
  nullifier: string;
  credentialExpiry: number;
}): string {
  return AbiCoder.defaultAbiCoder().encode(SIGNATURE_ABI, [
    params.proof,
    params.issuerQx,
    params.issuerQy,
    params.nullifier,
    params.credentialExpiry,
  ]);
}
