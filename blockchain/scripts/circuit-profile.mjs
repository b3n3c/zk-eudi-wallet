/**
 * Attributes the circuit's gates to the steps of `main` in eudi_zkp/src/main.nr,
 * by joining barretenberg's per-opcode gate counts with nargo's debug symbols.
 * Gates no opcode accounts for are reported as backend overhead.
 *
 *   node scripts/circuit-profile.mjs     -> benchmark/results/circuit_gates.csv
 */
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CIRCUIT_PATH = path.resolve(HERE, "../../eudi_zkp/target/eudi_zkp.json");
const OUT_DIR = path.resolve(process.env.OUT ?? path.join(HERE, "../../benchmark/results"));

/**
 * Steps of `main`, keyed by a fragment of the call that performs them. Order
 * matters where one fragment contains another.
 */
const STEPS = [
  ["Poseidon2::hash([identity_secret", "nullifier = Poseidon2(secret, userOpHash)"],
  ["exp_from_payload(", "credential expiry read from the signed payload"],
  ["b64url_encode(identity_json)", "disclosure digest (base64url + SHA-256)"],
  ["sha256_var(identity_b64", "disclosure digest (base64url + SHA-256)"],
  ["b64_len_for(identity_json_len)", "disclosure digest (base64url + SHA-256)"],
  ["assert_entry_signed(", "digest found in the signed _sd array"],
  ["b64url_encode_32(identity_digest)", "digest found in the signed _sd array"],
  ["identity_from_disclosure(", "administrative number read from the disclosure"],
  ["Poseidon2::hash(", "identity commitment = Poseidon2(id, len, passphrase)"],
  ["sha256_var(signing_input", "issuer signature: SHA-256 of the signed bytes"],
  ["limbs_to_bytes32(issuer_q", "issuer signature: key rebuilt from limbs"],
  ["ecdsa_secp256r1::verify_signature(issuer_qx", "issuer signature: P-256 ECDSA"],
  ["assert_cnf_coordinate(", "holder key located in cnf (x and y)"],
];

/** Inside `assert_key_binding`, one level further down. */
const KEY_BINDING_STEPS = [
  ["sha256_var(kb_signing_input", "key binding: SHA-256 of the KB-JWT"],
  ["ecdsa_secp256r1::verify_signature(holder_qx", "key binding: P-256 ECDSA"],
];
const KEY_BINDING_REST = "key binding: KB-JWT rebuilt and matched";

const circuit = JSON.parse(fs.readFileSync(CIRCUIT_PATH, "utf8"));
const api = await Barretenberg.new();
let stats;
try {
  const backend = new UltraHonkBackend(circuit.bytecode, api);
  stats = await api.circuitStats({
    circuit: {
      name: "eudi_zkp",
      bytecode: backend.acirUncompressedBytecode,
      verificationKey: new Uint8Array(0),
    },
    includeGatesPerOpcode: true,
    // The flavour the shipped verifier uses.
    settings: {
      ipaAccumulation: false,
      oracleHashType: "keccak",
      disableZk: false,
      optimizedSolidityVerifier: false,
    },
  });
} finally {
  await api.destroy();
}

const debug = JSON.parse(
  zlib.inflateRawSync(Buffer.from(circuit.debug_symbols, "base64")).toString("utf8"),
);
const info = debug.debug_infos[0];
const locations = info.location_tree.locations;
const files = circuit.file_map;

const mainFileId = Object.keys(files).find((id) => files[id].path.endsWith("src/main.nr"));
const mainSource = files[mainFileId].source;
const mainStart = mainSource.indexOf("\nfn main(");
const bodyStart = mainSource.indexOf(") {", mainStart);
const bodyEnd = bodyStart + /\r?\n\}\r?\n/.exec(mainSource.slice(bodyStart)).index;

/**
 * Opcodes before the first one with a source location carry none. They are
 * the range constraints on main's typed private inputs -- one per u8 or u32,
 * which is why there are about as many as the inputs have bytes.
 */
const firstLocated = Math.min(...Object.keys(info.acir_locations).map(Number));

/** Innermost first: every source span on the path from an opcode to the root. */
function frames(locationId) {
  const out = [];
  for (let id = locationId; id !== null && id !== undefined; id = locations[id].parent) {
    const { span, file } = locations[id].value;
    if (span.end > span.start) out.push({ file: String(file), ...span });
  }
  return out;
}

const text = (frame) => files[frame.file].source.slice(frame.start, frame.end);
const inMain = (frame) => frame.file === mainFileId;

function stepOf(locationId, opcode) {
  if (locationId === undefined) {
    return opcode < firstLocated
      ? "range checks on the private inputs (u8, u32)"
      : "no source location";
  }
  const chain = frames(locationId).filter(inMain);
  // The outermost frame inside main's body is the call main made.
  const outer = [...chain].reverse().find((f) => f.start > bodyStart && f.start < bodyEnd);
  if (!outer) {
    return chain.some((f) => f.start > mainStart && f.start < bodyStart)
      ? "range checks on private inputs"
      : "other";
  }
  const call = text(outer);
  if (call.startsWith("assert_key_binding(")) {
    const inner = chain.map(text);
    return (
      KEY_BINDING_STEPS.find(([fragment]) => inner.some((t) => t.startsWith(fragment)))?.[1] ??
      KEY_BINDING_REST
    );
  }
  return STEPS.find(([fragment]) => call.startsWith(fragment))?.[1] ?? "other checks in main";
}

const byStep = new Map();
stats.gatesPerOpcode.forEach((gates, opcode) => {
  const step = stepOf(info.acir_locations[String(opcode)], opcode);
  const entry = byStep.get(step) ?? { opcodes: 0, gates: 0 };
  entry.opcodes += 1;
  entry.gates += gates;
  byStep.set(step, entry);
});

const attributed = [...byStep.values()].reduce((sum, e) => sum + e.gates, 0);
const rows = [...byStep.entries()]
  .sort((a, b) => b[1].gates - a[1].gates)
  .map(([step, e]) => [step, e.opcodes, e.gates]);
rows.push(["backend overhead (lookup tables, public inputs)", 0, stats.numGates - attributed]);

const share = (gates) => ((100 * gates) / stats.numGates).toFixed(2);
const csv = [
  "step,acir_opcodes,gates,share_percent",
  ...rows.map(([step, opcodes, gates]) => `"${step}",${opcodes},${gates},${share(gates)}`),
  `"total",${stats.numAcirOpcodes},${stats.numGates},100.00`,
  `"dyadic circuit size (the power of two the prover pads to)",,${stats.numGatesDyadic},`,
].join("\n");

fs.mkdirSync(OUT_DIR, { recursive: true });
fs.writeFileSync(path.join(OUT_DIR, "circuit_gates.csv"), csv + "\n");

for (const [step, opcodes, gates] of rows) {
  console.log(`${String(gates).padStart(8)} ${share(gates).padStart(6)}%  ${String(opcodes).padStart(6)} opcodes  ${step}`);
}
console.log(
  `\n${stats.numGates} gates of ${stats.numGatesDyadic} (2^${Math.log2(stats.numGatesDyadic)}), ` +
    `${(100 * stats.numGates / stats.numGatesDyadic).toFixed(1)}% used, ` +
    `${stats.numGatesDyadic - stats.numGates} gates of headroom`,
);
console.log(`Wrote ${path.join(OUT_DIR, "circuit_gates.csv")}`);
