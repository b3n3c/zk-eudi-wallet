/**
 * Regenerates the Solidity verifier for the Noir circuit.
 *
 *   1. cd ../eudi_zkp && nargo compile      -> target/eudi_zkp.json
 *   2. node scripts/generate-verifier.mjs   -> contracts/verifiers/HonkVerifier.sol
 *   3. npx hardhat build
 *
 * Uses @aztec/bb.js so package.json pins the toolchain; its major version must
 * match the barretenberg version the Noir release targets (beta.26 -> 5.x).
 * `verifierTarget: 'evm'` (keccak transcript, zero-knowledge) must match the
 * browser prover's generateProof() option.
 *
 * Benchmark-only variants (`npm run gen:verifier:bench`), never deployed:
 *
 *   --no-zk       HonkVerifierNoZk.sol; its proofs leak witness information
 *   --optimized   HonkVerifierOptimized.sol, barretenberg's gas-optimised
 *                 template, written by the native `bb` (through WSL on Windows)
 *                 because the WebAssembly build lacks it
 *   --no-zk --optimized   HonkVerifierNoZkOptimized.sol
 *
 * A circuit path argument and `--out=<file>` build a verifier for another
 * circuit build (used by scripts/headroom.ts).
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";

const args = process.argv.slice(2);
const NO_ZK = args.includes("--no-zk");
const OPTIMIZED = args.includes("--optimized");
const CIRCUIT_JSON =
  args.find((arg) => !arg.startsWith("--")) ??
  path.resolve("../eudi_zkp/target/eudi_zkp.json");
const TARGET = NO_ZK ? "evm-no-zk" : "evm";
const OUT_FILE = path.resolve(
  args.find((arg) => arg.startsWith("--out="))?.slice("--out=".length) ??
    `contracts/verifiers/HonkVerifier${NO_ZK ? "NoZk" : ""}${OPTIMIZED ? "Optimized" : ""}.sol`,
);

if (!fs.existsSync(CIRCUIT_JSON)) {
  console.error(
    `Circuit artifact not found: ${CIRCUIT_JSON}\nRun \`nargo compile\` in the Noir package first.`,
  );
  process.exit(1);
}

/**
 * The native `bb` inside the installed bb.js package, and how to run it here.
 * There is no Windows build, but the Linux one runs under WSL.
 */
function nativeBb() {
  const require = createRequire(import.meta.url);
  const entry = require.resolve("@aztec/bb.js");
  const root = entry.slice(0, entry.lastIndexOf(`${path.sep}dest${path.sep}`));
  const windows = process.platform === "win32";
  const arch = process.arch === "arm64" ? "arm64" : "amd64";
  const platform = windows || process.platform === "linux" ? "linux" : "macos";
  const binary = path.join(root, "build", `${arch}-${platform}`, "bb");
  if (!fs.existsSync(binary)) {
    throw new Error(`no native bb at ${binary}; this bb.js release does not ship one for ${arch}-${platform}`);
  }
  if (!windows) return { run: (argv) => spawnSync(binary, argv, { encoding: "utf8" }), path: (p) => p };

  const wslPath = (p) => {
    const converted = spawnSync("wsl", ["-e", "wslpath", "-a", p], { encoding: "utf8" });
    if (converted.status !== 0) throw new Error(`WSL is needed to run bb on Windows:\n${converted.stderr}`);
    return converted.stdout.trim();
  };
  const wslBinary = wslPath(binary);
  return {
    run: (argv) => spawnSync("wsl", ["-e", wslBinary, ...argv], { encoding: "utf8" }),
    path: wslPath,
  };
}

const circuit = JSON.parse(fs.readFileSync(CIRCUIT_JSON, "utf8"));
console.log(`Circuit:  ${CIRCUIT_JSON} (noir ${circuit.noir_version})`);

const publicParams = (circuit.abi?.parameters ?? []).filter(
  (p) => p.visibility === "public",
);
console.log(`Public parameters: ${publicParams.map((p) => p.name).join(", ") || "(none)"}`);

// bb.js loads a 2^19-point SRS by default; size it from the circuit instead.
const api = await Barretenberg.new({ skipSrsInit: true });
try {
  const backend = new UltraHonkBackend(circuit.bytecode, api);
  const { numGatesDyadic } = await api.circuitStats({
    circuit: { name: "", bytecode: backend.acirUncompressedBytecode, verificationKey: new Uint8Array(0) },
    includeGatesPerOpcode: false,
    settings: {
      ipaAccumulation: false,
      oracleHashType: "keccak",
      disableZk: NO_ZK,
      optimizedSolidityVerifier: false,
    },
  });
  await api.initSRSChonk(Math.max(numGatesDyadic, 2 ** 19));
  const vk = await backend.getVerificationKey({ verifierTarget: TARGET });

  let solidity;
  if (OPTIMIZED) {
    const bb = nativeBb();
    const work = fs.mkdtempSync(path.join(os.tmpdir(), "zk-eudi-verifier-"));
    try {
      fs.writeFileSync(path.join(work, "vk"), vk);
      const result = bb.run([
        "write_solidity_verifier",
        "--optimized",
        ...(NO_ZK ? ["--disable_zk"] : []),
        "-k",
        bb.path(path.join(work, "vk")),
        "-o",
        bb.path(path.join(work, "Verifier.sol")),
      ]);
      if (result.status !== 0) throw new Error(`bb write_solidity_verifier failed:\n${result.stderr}`);
      solidity = fs.readFileSync(path.join(work, "Verifier.sol"), "utf8");
    } finally {
      fs.rmSync(work, { recursive: true, force: true });
    }
  } else {
    solidity = await backend.getSolidityVerifier(vk, { verifierTarget: TARGET });
  }

  fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true });
  fs.writeFileSync(OUT_FILE, solidity);

  // ZkEudiSmartAccount must build a bytes32[] of exactly this length.
  const expected = /NUMBER_OF_PUBLIC_INPUTS = (\d+)/.exec(solidity)?.[1];
  const pairingPoints = /PAIRING_POINTS_SIZE = (\d+)/.exec(solidity)?.[1];

  console.log(
    `Verifier: ${OUT_FILE} (${TARGET}${OPTIMIZED ? ", optimized" : ""}, vk ${vk.length} bytes)`,
  );
  if (expected && pairingPoints) {
    console.log(
      `publicInputs.length must be ${Number(expected) - Number(pairingPoints)} ` +
        `(= NUMBER_OF_PUBLIC_INPUTS ${expected} - PAIRING_POINTS_SIZE ${pairingPoints})`,
    );
  }
} finally {
  await api.destroy();
}
