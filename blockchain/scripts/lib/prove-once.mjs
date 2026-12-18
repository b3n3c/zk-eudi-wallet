/**
 * Proves one set of circuit inputs in its own process, so its peak memory is
 * the prover's alone. Prints a JSON line last.
 *
 *   node scripts/lib/prove-once.mjs <inputs.json> <threads> <evm|evm-no-zk> [circuit.json] [proof-out.json] [srs-points]
 *
 * The circuit defaults to the compiled eudi_zkp. With a proof-out path the proof
 * and public inputs are written there. Circuits padding past 2^19 rows need
 * srs-points, since bb.js loads 2^19 by default.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { Noir } from "@noir-lang/noir_js";

const DEFAULT_CIRCUIT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../eudi_zkp/target/eudi_zkp.json",
);

const [inputsPath, threadsArg = "16", target = "evm", circuitPath = DEFAULT_CIRCUIT, proofOut, srsPoints] =
  process.argv.slice(2);
const circuit = JSON.parse(fs.readFileSync(circuitPath, "utf8"));
const inputs = JSON.parse(fs.readFileSync(inputsPath, "utf8"));

let started = performance.now();
const api = await Barretenberg.new({
  threads: Number(threadsArg),
  ...(srsPoints ? { srsSize: Number(srsPoints) } : {}),
});
const backend = new UltraHonkBackend(circuit.bytecode, api);
const noir = new Noir(circuit);
const initMs = performance.now() - started;

started = performance.now();
const { witness } = await noir.execute(inputs);
const witnessMs = performance.now() - started;

started = performance.now();
const { proof, publicInputs } = await backend.generateProof(witness, { verifierTarget: target });
const proveMs = performance.now() - started;

await api.destroy();

if (proofOut) {
  fs.writeFileSync(
    proofOut,
    JSON.stringify({ proof: "0x" + Buffer.from(proof).toString("hex"), publicInputs }),
  );
}

console.log(
  JSON.stringify({
    initMs: Math.round(initMs),
    witnessMs: Math.round(witnessMs),
    proveMs: Math.round(proveMs),
    proofBytes: proof.length,
    // Kilobytes on every platform Node supports.
    maxRssMb: Math.round(process.resourceUsage().maxRSS / 1024),
  }),
);
