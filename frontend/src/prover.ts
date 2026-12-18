import { Noir, type CompiledCircuit } from "@noir-lang/noir_js";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import {
  PUBLIC_INPUT_INDEX,
  witnessFor,
  type SignedBytes,
} from "@zk-eudi/proof-inputs";

import { capture } from "./capture.js";
import { timed } from "./timing.js";
import {
  bytesToHex,
  encodeAbiParameters,
  parseAbiParameters,
  type Hex,
} from "viem";

// Aliased in vite.config.ts / tsconfig.json to ../eudi_zkp/target/eudi_zkp.json
import circuitJson from "@circuit";

const circuit = circuitJson as unknown as CompiledCircuit;

if (import.meta.env.DEV) {
  // Lets captured inputs be replayed from the devtools console. Witness
  // generation needs acvm_js only, not the proving backend.
  (globalThis as Record<string, unknown>).__zkDebug = {
    circuit,
    execute: (inputs: unknown) => new Noir(circuit).execute(inputs as never),
  };
}

/**
 * Browser-side prover. The credential, the issuer signature, the disclosure
 * salt and the identity secret never leave the tab; what leaves is a Honk
 * proof plus the public values the smart account re-derives on chain.
 */

/**
 * Byte length of an UltraHonk proof for this circuit. It changes whenever the
 * circuit does; `npm test` prints the current value.
 */
export const PROOF_BYTE_LENGTH = 9_920;

/** ABI encoding of ZkEudiSmartAccount's `userOp.signature` field. */
const SIGNATURE_ABI = parseAbiParameters(
  "bytes proof, bytes32 issuerQx, bytes32 issuerQy, bytes32 nullifier, " +
    "uint48 credentialExpiry",
);

let backendPromise:
  | Promise<{ noir: Noir; backend: UltraHonkBackend }>
  | undefined;

/** bb.js loads a multi-megabyte wasm module, so build it once per tab. */
async function getProver() {
  backendPromise ??= (async () => {
    const api = await Barretenberg.new();
    return {
      noir: new Noir(circuit),
      backend: new UltraHonkBackend(circuit.bytecode, api),
    };
  })();
  return backendPromise;
}

/**
 * Proves that the holder of a credential signed by (issuerQx, issuerQy) holds
 * the identity behind the commitment and authorises exactly this
 * UserOperation, and ABI-encodes the result into the shape
 * `ZkEudiSmartAccount._validateSignature` decodes.
 *
 * `nullifier` is not a free choice: the circuit derives it as
 * `Poseidon2(identitySecret, userOpHash_hi, userOpHash_lo)` and asserts it.
 */
export async function generateIdentityProofSignature(params: {
  /** SD-JWT VC presentation as returned by the wallet. */
  presentation: string;
  userOpHash: Hex;
  issuerQx: Hex;
  issuerQy: Hex;
  nullifier: Hex;
  identitySecret: Hex;
  /** The holder's secret. Never leaves this tab, and never reaches the chain. */
  passphrase: Hex;
  onProgress?: (line: string) => void;
}): Promise<Hex> {
  const report = params.onProgress ?? (() => {});

  report("  loading the proving backend...");
  const { noir, backend } = await timed("prover_start", getProver);

  // Throws with a precise message if the credential is not in a shape the
  // circuit handles.
  const { inputs, credentialExpiry, signedBytes } = await witnessFor({
    presentation: params.presentation,
    userOpHash: params.userOpHash,
    issuerQx: params.issuerQx,
    issuerQy: params.issuerQy,
    nullifier: params.nullifier,
    identitySecret: params.identitySecret,
    passphrase: params.passphrase,
  });

  if (import.meta.env.DEV) {
    // Lets a failing run be diffed against the same inputs rebuilt in Node.
    void fetch("/__dev/capture/inputs", {
      method: "POST",
      body: JSON.stringify(inputs),
    }).catch(() => {});
  }
  capture("06-circuit-inputs.json", inputs);

  report("  generating the witness...");
  let witness: Uint8Array;
  try {
    witness = (await timed("witness", () => noir.execute(inputs as never))).witness;
  } catch (error) {
    throw await explainExecutionFailure(error, signedBytes, params);
  }

  report("  proving...");

  // 'evm' selects the keccak-transcript ZK Honk flavour. It MUST match the
  // verifierTarget used by blockchain/scripts/generate-verifier.mjs.
  const { proof, publicInputs } = await timed("prove", () =>
    backend.generateProof(witness, { verifierTarget: "evm" }),
  );
  report(`  proof ready, ${proof.length} bytes`);

  if (import.meta.env.DEV) {
    console.debug(
      `[prover] proof ${proof.length} bytes, ${publicInputs.length} public inputs`,
      publicInputs,
    );
  }

  const signature = encodeAbiParameters(SIGNATURE_ABI, [
    bytesToHex(proof),
    params.issuerQx,
    params.issuerQy,
    params.nullifier,
    credentialExpiry,
  ]);

  capture("07-public-inputs.json", labelled(publicInputs));
  capture("08-proof.hex", bytesToHex(proof));
  capture("09-signature.hex", signature);

  return signature;
}

/** The public inputs with the name of each slot, in the verifier's order. */
function labelled(publicInputs: string[]) {
  const names: string[] = [];
  for (const [name, slots] of Object.entries(PUBLIC_INPUT_INDEX)) {
    slots.forEach((slot, i) => {
      names[slot] = slots.length > 1 ? `${name}.${i === 0 ? "hi" : "lo"}` : name;
    });
  }
  return publicInputs.map((value, index) => ({ index, name: names[index], value }));
}

/**
 * A signature of the real shape and size with a zeroed proof, so the bundler can
 * price `preVerificationGas` before the proof exists.
 */
export function stubSignature(): Hex {
  const zero = `0x${"00".repeat(32)}` as Hex;
  return encodeAbiParameters(SIGNATURE_ABI, [
    `0x${"00".repeat(PROOF_BYTE_LENGTH)}` as Hex,
    zero,
    zero,
    zero,
    0,
  ]);
}

/**
 * Turns a circuit assertion into something that names its own cause. The
 * ECDSA assertion says only that the signature did not verify; WebCrypto can
 * say whether the credential, the key or the toolchain is at fault.
 */
async function explainExecutionFailure(
  error: unknown,
  located: SignedBytes,
  params: { issuerQx: Hex; issuerQy: Hex },
): Promise<Error> {
  const message = error instanceof Error ? error.message : String(error);
  if (!message.includes("issuer signature")) {
    return error instanceof Error ? error : new Error(message);
  }

  let verdict: string;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      {
        kty: "EC",
        crv: "P-256",
        x: base64UrlFromHex(params.issuerQx),
        y: base64UrlFromHex(params.issuerQy),
        ext: true,
      },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const verified = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      located.signature as unknown as BufferSource,
      located.signingInput as unknown as BufferSource,
    );
    verdict = verified
      ? "WebCrypto verifies the same signature under the same key, so the " +
        "credential and the key are both fine and the circuit disagrees with " +
        "the platform -- report this with the captured inputs"
      : "WebCrypto agrees: this signature does not verify under that key. The " +
        "key passed to the prover is not the one that signed the credential";
  } catch (cause) {
    verdict = `could not cross-check with WebCrypto: ${
      cause instanceof Error ? cause.message : String(cause)
    }`;
  }

  return new Error(
    [
      message,
      "",
      `  issuer key:    ${params.issuerQx}`,
      `  signing input: ${located.signingInput.length} bytes`,
      `  signature:     ${located.signature.length} bytes`,
      "",
      `  ${verdict}.`,
    ].join("\n"),
  );
}

/** A 0x-prefixed 32-byte value as the base64url a JWK coordinate wants. */
function base64UrlFromHex(value: Hex): string {
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = Number.parseInt(value.slice(2 + i * 2, 4 + i * 2), 16);
  }
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}
