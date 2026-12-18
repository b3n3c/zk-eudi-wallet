import { createHash } from "node:crypto";

import { BarretenbergSync } from "@aztec/bb.js";
import { BN254_FR_MODULUS } from "@zk-eudi/proof-inputs";

/**
 * A Groth16 baseline on BN254 for the cross-system comparison. It prices only
 * the verifier, whose cost does not depend on the circuit, so there is no
 * circuit: the setup's trapdoor comes from a fixed seed and is kept, which lets
 * anyone forge proofs the verifier accepts. Never use it for anything real.
 *
 * The verifier checks e(-A, B) e(alpha, beta) e(vk_x, gamma) e(C, delta) = 1 with
 * vk_x = IC_0 + sum x_i IC_i, as snarkjs's does. Choosing a and b and solving
 *
 *     a b = alpha beta + l gamma + c delta,   l = ic_0 + sum x_i ic_i
 *
 * for c gives an accepted proof.
 */

const R = BN254_FR_MODULUS;
/** BN254's base field: coordinates are below this. */
const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;

const SEED = "zk-eudi-wallet:groth16-baseline:v1";

/** The largest public-input count the generated verifiers cover. */
export const GROTH16_MAX_INPUTS = 16;

/** Public-input counts a verifier is generated for. 9 is this project's. */
export const GROTH16_INPUT_COUNTS = [1, 4, 9, 16] as const;

type G1 = { x: bigint; y: bigint };
/** Coordinates in F_p^2 as [real, imaginary]. */
type G2 = { x: [bigint, bigint]; y: [bigint, bigint] };

const G1_GENERATOR: G1 = { x: 1n, y: 2n };
const G2_GENERATOR: G2 = {
  x: [
    10857046999023057135944570762232829481370756359578518086990519993285655852781n,
    11559732032986387107991004021392285783925812861821192530917403151452391805634n,
  ],
  y: [
    8495653923123431417604973247489272438418190587263600148770280649306958101930n,
    4082367875863433681332203403145435568316851327593401208105741076214120093531n,
  ],
};

const mod = (value: bigint) => ((value % R) + R) % R;

function powMod(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % R;
    b = (b * b) % R;
    e >>= 1n;
  }
  return result;
}

/** A nonzero scalar derived from the seed and a label. */
function scalar(label: string): bigint {
  const digest = createHash("sha256").update(`${SEED}:${label}`).digest("hex");
  return mod(BigInt("0x" + digest)) || 1n;
}

const toBytes = (value: bigint) =>
  Uint8Array.from(Buffer.from(value.toString(16).padStart(64, "0"), "hex"));
const fromBytes = (bytes: Uint8Array) =>
  BigInt("0x" + Buffer.from(bytes).toString("hex"));

let curve: BarretenbergSync | undefined;
async function api() {
  curve ??= await BarretenbergSync.new();
  return curve;
}

async function g1Mul(k: bigint): Promise<G1> {
  const { point } = (await api()).bn254G1Mul({
    point: { x: toBytes(G1_GENERATOR.x), y: toBytes(G1_GENERATOR.y) },
    scalar: toBytes(mod(k)),
  });
  return { x: fromBytes(point.x), y: fromBytes(point.y) };
}

async function g2Mul(k: bigint): Promise<G2> {
  const { point } = (await api()).bn254G2Mul({
    point: {
      x: [toBytes(G2_GENERATOR.x[0]), toBytes(G2_GENERATOR.x[1])],
      y: [toBytes(G2_GENERATOR.y[0]), toBytes(G2_GENERATOR.y[1])],
    },
    scalar: toBytes(mod(k)),
  });
  return {
    x: [fromBytes(point.x[0]), fromBytes(point.x[1])],
    y: [fromBytes(point.y[0]), fromBytes(point.y[1])],
  };
}

const trapdoor = {
  alpha: scalar("alpha"),
  beta: scalar("beta"),
  gamma: scalar("gamma"),
  delta: scalar("delta"),
  ic: Array.from({ length: GROTH16_MAX_INPUTS + 1 }, (_, i) => scalar(`ic${i}`)),
  /** Fixed, so B is computed once. */
  b: scalar("b"),
};

/**
 * A proof the baseline verifier accepts for `publicInputs`, as the 256 bytes
 * it reads: A, then B in the precompile's imaginary-first order, then C.
 * `label` picks `a`, so two proofs of the same inputs differ like real ones.
 */
export async function groth16ProofFor(
  publicInputs: readonly (bigint | string)[],
  label = "proof",
): Promise<string> {
  const inputs = publicInputs.map((x) => BigInt(x));
  if (inputs.length > GROTH16_MAX_INPUTS) {
    throw new Error(`the baseline verifiers take at most ${GROTH16_MAX_INPUTS} inputs`);
  }
  let l = trapdoor.ic[0]!;
  inputs.forEach((x, i) => {
    if (x >= R) throw new Error(`public input ${i} is not below the BN254 scalar field`);
    l = mod(l + x * trapdoor.ic[i + 1]!);
  });

  const a = scalar(`a:${label}:${inputs.join(",")}`);
  const c = mod(
    (a * trapdoor.b - trapdoor.alpha * trapdoor.beta - l * trapdoor.gamma) *
      powMod(trapdoor.delta, R - 2n),
  );

  const [A, B, C] = await Promise.all([g1Mul(a), g2Mul(trapdoor.b), g1Mul(c)]);
  const words = [A.x, A.y, B.x[1], B.x[0], B.y[1], B.y[0], C.x, C.y];
  return "0x" + words.map((w) => w.toString(16).padStart(64, "0")).join("");
}

/** Solidity for one verifier per entry of `GROTH16_INPUT_COUNTS`. */
export async function groth16VerifierSource(): Promise<string> {
  const [alpha, beta, gamma, delta, ...ic] = await Promise.all([
    g1Mul(trapdoor.alpha),
    g2Mul(trapdoor.beta),
    g2Mul(trapdoor.gamma),
    g2Mul(trapdoor.delta),
    ...trapdoor.ic.map((k) => g1Mul(k)),
  ]);

  const constant = (name: string, value: bigint) =>
    `uint256 constant ${name} = ${value};`;
  const g2Constants = (name: string, p: G2) => [
    constant(`${name}_X1`, p.x[1]),
    constant(`${name}_X2`, p.x[0]),
    constant(`${name}_Y1`, p.y[1]),
    constant(`${name}_Y2`, p.y[0]),
  ];

  const header = [
    "// SPDX-License-Identifier: MIT",
    "pragma solidity ^0.8.24;",
    "",
    'import "../IZkVerifier.sol";',
    "",
    "// GENERATED by scripts/generate-groth16-baseline.ts. Do not edit.",
    "//",
    "// Groth16 verifiers on BN254 in the shape snarkjs generates, for the",
    "// cross-system comparison only. The setup's trapdoor is public (see",
    "// scripts/lib/groth16.ts), so these accept forged proofs: NEVER deploy.",
    "",
    constant("R", R),
    constant("Q", Q),
    constant("ALPHA_X", alpha.x),
    constant("ALPHA_Y", alpha.y),
    ...g2Constants("BETA", beta),
    ...g2Constants("GAMMA", gamma),
    ...g2Constants("DELTA", delta),
    ...ic.flatMap((p, i) => [constant(`IC${i}_X`, p.x), constant(`IC${i}_Y`, p.y)]),
  ];

  const contracts = GROTH16_INPUT_COUNTS.map((n) => {
    const accumulate = Array.from(
      { length: n },
      (_, i) =>
        `            mulAcc(vk, IC${i + 1}_X, IC${i + 1}_Y, calldataload(add(publicInputs.offset, ${i * 32})))`,
    );
    return `
/// @notice Groth16 verification of a 256-byte proof with ${n} public input${n === 1 ? "" : "s"}.
contract Groth16Verifier${n} is IZkVerifier {
    function verify(
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external view override returns (bool valid) {
        if (proof.length != 256 || publicInputs.length != ${n}) return false;
        assembly {
            function checkField(v) {
                if iszero(lt(v, R)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            // vk += s * (x, y), through the ecMul and ecAdd precompiles.
            function mulAcc(vk, x, y, s) {
                checkField(s)
                let m := mload(0x40)
                mstore(m, x)
                mstore(add(m, 0x20), y)
                mstore(add(m, 0x40), s)
                if iszero(staticcall(gas(), 0x07, m, 0x60, m, 0x40)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
                mstore(add(m, 0x40), mload(vk))
                mstore(add(m, 0x60), mload(add(vk, 0x20)))
                if iszero(staticcall(gas(), 0x06, m, 0x80, vk, 0x40)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            let vk := mload(0x40)
            mstore(0x40, add(vk, 0x40))
            mstore(vk, IC0_X)
            mstore(add(vk, 0x20), IC0_Y)
${accumulate.join("\n")}

            // e(-A, B) e(alpha, beta) e(vk_x, gamma) e(C, delta) == 1
            let p := mload(0x40)
            mstore(p, calldataload(proof.offset))
            mstore(add(p, 0x20), mod(sub(Q, calldataload(add(proof.offset, 0x20))), Q))
            calldatacopy(add(p, 0x40), add(proof.offset, 0x40), 0x80)
            mstore(add(p, 0xc0), ALPHA_X)
            mstore(add(p, 0xe0), ALPHA_Y)
            mstore(add(p, 0x100), BETA_X1)
            mstore(add(p, 0x120), BETA_X2)
            mstore(add(p, 0x140), BETA_Y1)
            mstore(add(p, 0x160), BETA_Y2)
            mstore(add(p, 0x180), mload(vk))
            mstore(add(p, 0x1a0), mload(add(vk, 0x20)))
            mstore(add(p, 0x1c0), GAMMA_X1)
            mstore(add(p, 0x1e0), GAMMA_X2)
            mstore(add(p, 0x200), GAMMA_Y1)
            mstore(add(p, 0x220), GAMMA_Y2)
            calldatacopy(add(p, 0x240), add(proof.offset, 0xc0), 0x40)
            mstore(add(p, 0x280), DELTA_X1)
            mstore(add(p, 0x2a0), DELTA_X2)
            mstore(add(p, 0x2c0), DELTA_Y1)
            mstore(add(p, 0x2e0), DELTA_Y2)
            let ok := staticcall(gas(), 0x08, p, 0x300, p, 0x20)
            valid := and(ok, mload(p))
        }
    }
}`;
  });

  return [...header, ...contracts].join("\n") + "\n";
}
