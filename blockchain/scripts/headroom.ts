import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import hre from "hardhat";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import {
  computeNullifier,
  parseSdJwtVc,
  toHex32,
  witnessFor,
} from "@zk-eudi/proof-inputs";

import { attachKeyBinding, createSyntheticCredential } from "./lib/credential.js";
import { executorFromEnv, ProveFailure, type Executor } from "./lib/executors.js";
import { deployHonkVerifier } from "./lib/verifier.js";

/**
 * Measures how much larger a credential the circuit could take. The signed
 * bytes live in a fixed SIGNING_INPUT_LEN buffer (3,072), which a real PID
 * nearly fills. For each buffer size this compiles the circuit and records
 * gates, proving time and memory, and verifier gas and bytecode for both
 * verifier templates. The shipped size's verifier must match HonkVerifier.sol.
 *
 * Needs nargo (through WSL on Windows) and the native bb from bb.js.
 *
 *   npx hardhat run scripts/headroom.ts
 *   SIZES=3072,4096 RUNS=1 npx hardhat run scripts/headroom.ts
 *   EXECUTOR=android npx hardhat run scripts/headroom.ts
 *
 * With EXECUTOR=android proofs are made in Chrome on the phone; a size that
 * fails to prove is recorded rather than stopping the sweep.
 */

const SIZES = (process.env.SIZES ?? "2048,3072,4096,4608,5120")
  .split(",")
  .map((n) => Number(n.trim()))
  .filter((n) => n > 0);
const RUNS = Number(process.env.RUNS ?? 3);
const THREADS = process.env.THREADS ? Number(process.env.THREADS) : undefined;
const OUT_BASE = "../benchmark/results";
const PRESENTATION_FILE = process.env.PRESENTATION_FILE ?? "./presentation.txt";

const PASSPHRASE = toHex32(0x1234n);
const IDENTITY_SECRET = toHex32(0x5678n);

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CIRCUIT_DIR = path.resolve(HERE, "../../eudi_zkp");
/**
 * Outside the repository: nargo resolves to the outermost Nargo.toml above the
 * directory it runs in, so a copy nested under eudi_zkp/ would quietly compile
 * eudi_zkp itself. Removed afterwards.
 */
const WORK_DIR = path.join(os.tmpdir(), "zk-eudi-headroom");
/** Inside the Hardhat sources, so they compile; removed afterwards. */
const VERIFIER_DIR = path.resolve(HERE, "../contracts/verifiers/headroom");
const GENERATOR = path.resolve(HERE, "generate-verifier.mjs");
const SHIPPED_VERIFIER = path.resolve(HERE, "../contracts/verifiers/HonkVerifier.sol");
const SHIPPED_SIZE = 3072;

const DECLARATION = /^global SIGNING_INPUT_LEN: u32 = \d+;/m;

const say = (line = "") => fs.writeSync(1, `${line}\n`);

type Variant = {
  size: number;
  dir: string;
  circuitFile: string;
  gates?: number;
  circuitSize?: number;
  opcodes?: number;
};

type Run = {
  witnessMs: number;
  proveMs: number;
  proofBytes: number;
  maxRssMb: number;
  proofFile: string;
  /** The executor's own columns. */
  extra: Record<string, string>;
  /** Why a browser made no proof; there is then nothing to verify. */
  failed?: string;
};

function nargoCompile(dir: string) {
  const result =
    process.platform === "win32"
      ? spawnSync("wsl", ["-e", "bash", "-lc", `cd "$(wslpath -a '${dir}')" && nargo compile`], {
          encoding: "utf8",
        })
      : spawnSync("nargo", ["compile"], { cwd: dir, encoding: "utf8" });
  if (result.status !== 0) {
    throw new Error(`nargo compile failed in ${dir}:\n${result.stderr}${result.stdout}`);
  }
}

function generateVerifier(circuitFile: string, out: string, optimized: boolean) {
  const result = spawnSync(
    process.execPath,
    [GENERATOR, circuitFile, `--out=${out}`, ...(optimized ? ["--optimized"] : [])],
    { encoding: "utf8", cwd: path.resolve(HERE, "..") },
  );
  if (result.status !== 0) {
    throw new Error(`generate-verifier failed for ${circuitFile}:\n${result.stderr}${result.stdout}`);
  }
}

async function proveOnce(
  executor: Executor,
  threads: number,
  variant: Variant,
  inputsFile: string,
  proofFile: string,
  run: number,
): Promise<Run> {
  try {
    const measured = await executor.prove({
      label: `${variant.size}-byte buffer, run ${run} of ${RUNS}`,
      inputsFile,
      threads,
      target: "evm",
      circuitFile: variant.circuitFile,
      proofOut: proofFile,
      // bb.js loads 2^19 points by default, too few past it.
      srsPoints: Math.max(variant.circuitSize!, 2 ** 19),
    });
    return { ...measured, proofFile };
  } catch (error) {
    // A size a browser cannot prove is what this sweep is looking for.
    if (!(error instanceof ProveFailure)) throw error;
    return {
      witnessMs: Number.NaN,
      proveMs: Number.NaN,
      proofBytes: Number.NaN,
      maxRssMb: Number.NaN,
      proofFile,
      extra: error.extra,
      failed: `${error.outcome}: ${error.message}`,
    };
  }
}

const median = (values: number[]) => {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2;
};

async function main() {
  const executor = await executorFromEnv();
  fs.rmSync(WORK_DIR, { recursive: true, force: true });
  fs.rmSync(VERIFIER_DIR, { recursive: true, force: true });
  try {
    await measure(executor);
  } finally {
    await executor.finish();
    fs.rmSync(WORK_DIR, { recursive: true, force: true });
    fs.rmSync(VERIFIER_DIR, { recursive: true, force: true });
  }
}

async function measure(executor: Executor) {
  const outDir = await executor.prepare(OUT_BASE);
  const threads = THREADS ?? executor.defaultThreads()[0]!;
  const source = fs.readFileSync(path.join(CIRCUIT_DIR, "src", "main.nr"), "utf8");
  if (!DECLARATION.test(source)) {
    throw new Error("main.nr no longer declares SIGNING_INPUT_LEN the way this script expects");
  }

  say(`Compiling ${SIZES.length} builds of the circuit`);
  const variants: Variant[] = SIZES.map((size) => {
    const dir = path.join(WORK_DIR, `L${size}`);
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.copyFileSync(path.join(CIRCUIT_DIR, "Nargo.toml"), path.join(dir, "Nargo.toml"));
    fs.writeFileSync(
      path.join(dir, "src", "main.nr"),
      source.replace(DECLARATION, `global SIGNING_INPUT_LEN: u32 = ${size};`),
    );
    nargoCompile(dir);
    say(`  SIGNING_INPUT_LEN = ${size}`);
    return { size, dir, circuitFile: path.join(dir, "target", "eudi_zkp.json") };
  });

  // Gates, as the shipped verifier's flavour counts them.
  const api = await Barretenberg.new();
  try {
    for (const variant of variants) {
      const circuit = JSON.parse(fs.readFileSync(variant.circuitFile, "utf8"));
      const backend = new UltraHonkBackend(circuit.bytecode, api);
      const stats = await api.circuitStats({
        circuit: {
          name: "eudi_zkp",
          bytecode: (backend as any).acirUncompressedBytecode,
          verificationKey: new Uint8Array(0),
        },
        includeGatesPerOpcode: false,
        settings: {
          ipaAccumulation: false,
          oracleHashType: "keccak",
          disableZk: false,
          optimizedSolidityVerifier: false,
        },
      });
      variant.gates = stats.numGates;
      variant.circuitSize = stats.numGatesDyadic;
      variant.opcodes = stats.numAcirOpcodes;
      say(
        `  ${String(variant.size).padStart(5)} bytes: ${variant.gates} gates, ` +
          `2^${Math.log2(variant.circuitSize)} (${((100 * variant.gates) / variant.circuitSize).toFixed(1)}% full)`,
      );
    }
  } finally {
    await api.destroy();
  }

  // One synthetic credential's inputs, the signed bytes re-padded per size.
  const credential = await createSyntheticCredential();
  const userOpHash = toHex32(0xabcdn);
  const presentation = attachKeyBinding({
    presentation: credential.presentation,
    holderKey: credential.holderKey.privateKey,
    nonce: userOpHash.slice(2),
  });
  const { inputs } = await witnessFor({
    presentation,
    userOpHash,
    issuerQx: credential.issuerQx,
    issuerQy: credential.issuerQy,
    nullifier: await computeNullifier(IDENTITY_SECRET, userOpHash),
    identitySecret: IDENTITY_SECRET,
    passphrase: PASSPHRASE,
  });
  const signed = (inputs as any).signing_input as number[];
  const signedLength = Number((inputs as any).signing_input_len);
  const inputFiles = new Map<number, string>();
  for (const variant of variants) {
    if (signedLength > variant.size) {
      throw new Error(`the synthetic credential's ${signedLength} signed bytes do not fit ${variant.size}`);
    }
    const padded = Array.from({ length: variant.size }, (_, i) => (i < signed.length ? signed[i]! : 0));
    const file = path.join(variant.dir, "inputs.json");
    fs.writeFileSync(file, JSON.stringify({ ...inputs, signing_input: padded }));
    inputFiles.set(variant.size, file);
  }
  const captured = fs.existsSync(PRESENTATION_FILE)
    ? parseSdJwtVc(fs.readFileSync(PRESENTATION_FILE, "utf8").trim()).signingInput.length
    : undefined;

  say(`\nProving: ${RUNS} runs per size, ${threads} threads, synthetic credential (${signedLength} signed bytes)`);
  say(executor.describe());
  const runs = new Map<number, Run[]>(variants.map((v) => [v.size, []]));
  for (let run = 1; run <= RUNS; run++) {
    for (const variant of variants) {
      const measured = await proveOnce(
        executor,
        threads,
        variant,
        inputFiles.get(variant.size)!,
        path.join(variant.dir, `proof-${run}.json`),
        run,
      );
      runs.get(variant.size)!.push(measured);
      say(
        `  run ${run}/${RUNS}  ${String(variant.size).padStart(5)} bytes  ` +
          (measured.failed
            ? `FAILED, ${measured.failed}`
            : `prove ${String(measured.proveMs).padStart(6)} ms  peak ${measured.maxRssMb} MB`),
      );
    }
  }

  say("\nGenerating and compiling the verifiers");
  const files: string[] = [];
  for (const variant of variants) {
    for (const optimized of [false, true]) {
      const file = path.join(VERIFIER_DIR, `L${variant.size}${optimized ? "Optimized" : ""}.sol`);
      generateVerifier(variant.circuitFile, file, optimized);
      files.push(file);
    }
  }
  const shippedMatches =
    SIZES.includes(SHIPPED_SIZE) &&
    fs.existsSync(SHIPPED_VERIFIER) &&
    fs.readFileSync(path.join(VERIFIER_DIR, `L${SHIPPED_SIZE}.sol`)).equals(fs.readFileSync(SHIPPED_VERIFIER));
  if (SIZES.includes(SHIPPED_SIZE)) {
    say(
      shippedMatches
        ? `  the ${SHIPPED_SIZE}-byte build's verifier is byte-identical to the shipped one`
        : `  WARNING: the ${SHIPPED_SIZE}-byte build's verifier differs from contracts/verifiers/HonkVerifier.sol`,
    );
  }
  const built = await hre.solidity.build(files, { quiet: true });
  if (!hre.solidity.isSuccessfulBuildResult(built)) {
    throw new Error(`compiling the verifiers failed: ${JSON.stringify(built)}`);
  }
  for (const [file, result] of built) {
    if ((result as any).type !== "BUILD_SUCCESS" && (result as any).type !== "CACHE_HIT") {
      throw new Error(`compiling ${file} failed: ${JSON.stringify(result)}`);
    }
  }

  // Every proof, through both verifier templates.
  const { ethers } = await hre.network.create();
  const deploy = async (size: number, optimized: boolean) => {
    const name = `contracts/verifiers/headroom/L${size}${optimized ? "Optimized" : ""}.sol:HonkVerifier`;
    const { verifier, libraries } = await deployHonkVerifier(ethers, name);
    let code = 0;
    for (const address of [await verifier.getAddress(), ...Object.values(libraries)]) {
      code += ((await ethers.provider.getCode(address)).length - 2) / 2;
    }
    return { verifier, code };
  };
  const verifyGas = async (verifier: any, file: string) => {
    const { proof, publicInputs } = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!(await verifier.verify(proof, publicInputs))) throw new Error(`${file}: verify() said no`);
    // And turns down the same proof for a different statement, by returning
    // false or by reverting.
    const changed = [...publicInputs];
    changed[changed.length - 1] = toHex32(BigInt(changed.at(-1)) ^ 1n);
    if (await verifier.verify(proof, changed).catch(() => false)) {
      throw new Error(`${file}: verify() accepted a changed public input`);
    }
    const required = Number(await verifier.verify.estimateGas(proof, publicInputs));
    const receipt = await (
      await verifier.verify.send(proof, publicInputs, { gasLimit: required + 100_000 })
    ).wait();
    return Number(receipt!.gasUsed);
  };

  say("\nOn chain");
  const header = [
    "signing_input_bytes",
    "run",
    "acir_opcodes",
    "gates",
    "circuit_size",
    "fits_captured_pid",
    "captured_pid_signed_bytes",
    "witness_ms",
    "prove_ms",
    "max_rss_mb",
    "proof_bytes",
    "verify_gas",
    "verify_gas_optimized",
    "verifier_code_bytes",
    "verifier_code_bytes_optimized",
    ...executor.columns,
  ];
  const rows: string[][] = [];
  for (const variant of variants) {
    const standard = await deploy(variant.size, false);
    const optimized = await deploy(variant.size, true);
    const gas: number[] = [];
    const gasOptimized: number[] = [];
    for (const [index, run] of runs.get(variant.size)!.entries()) {
      if (!run.failed) {
        gas.push(await verifyGas(standard.verifier, run.proofFile));
        gasOptimized.push(await verifyGas(optimized.verifier, run.proofFile));
      }
      rows.push([
        String(variant.size),
        String(index + 1),
        String(variant.opcodes),
        String(variant.gates),
        String(variant.circuitSize),
        captured === undefined ? "" : captured <= variant.size ? "yes" : "no",
        captured === undefined ? "" : String(captured),
        ...(run.failed
          ? ["", "", "", "", "", ""]
          : [
              String(run.witnessMs),
              String(run.proveMs),
              String(run.maxRssMb),
              String(run.proofBytes),
              String(gas.at(-1)),
              String(gasOptimized.at(-1)),
            ]),
        String(standard.code),
        String(optimized.code),
        ...executor.columns.map((column) => run.extra[column] ?? ""),
      ]);
    }
    const taken = runs.get(variant.size)!.filter((run) => !run.failed);
    say(
      `  ${String(variant.size).padStart(5)} bytes  2^${Math.log2(variant.circuitSize!)}  ` +
        (taken.length === 0
          ? "no proof made"
          : `prove ${median(taken.map((r) => r.proveMs)).toFixed(0).padStart(6)} ms  ` +
            `peak ${Math.max(...taken.map((r) => r.maxRssMb))} MB  ` +
            `verify ${median(gas)} gas (optimised ${median(gasOptimized)})`),
    );
  }

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(
    path.join(outDir, "headroom.csv"),
    [header.join(","), ...rows.map((r) => r.join(","))].join("\n") + "\n",
  );
  say(`\nWrote ${path.join(outDir, "headroom.csv")}`);
  if (captured !== undefined) say(`The captured PID signs ${captured} bytes.`);
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
