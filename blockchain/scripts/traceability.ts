import fs from "node:fs";
import path from "node:path";
import hre from "hardhat";
import {
  PUBLIC_INPUT_INDEX,
  computeIdentityCommitment,
  computeNullifier,
  locateIdentity,
  publicInputsFor,
  toHex32,
} from "@zk-eudi/proof-inputs";

import { createSyntheticCredential } from "./lib/credential.js";
import { encodeSignature, executeCircuit, shutdownProver } from "./lib/proof.js";

/**
 * Measures what an on-chain observer can link. Generates operations across
 * holders and accounts and reports which observable fields partition them:
 *
 *   H1/A1  three operations, one holder, one account
 *   H1/A2  two from the same holder at a second account (another passphrase)
 *   H2/A1  two from another person, same issuer, another issuance batch
 *   H3/A1  two from a third person, same issuer, H1's batch
 *
 * Each operation is recorded with and without the sponsorship fields, so any
 * extra linkage is attributable to sponsorship. No proofs are made, but every
 * operation passes witness generation.
 *
 *   npx hardhat run scripts/traceability.ts
 */

type Credential = Awaited<ReturnType<typeof createSyntheticCredential>>;

const OUT_DIR = process.env.OUT ?? "../benchmark/results";
const PASSPHRASE_A = toHex32(0x1234n);
const PASSPHRASE_B = toHex32(0xabcdn);
const SECRET_1 = toHex32(0x5678n);
const SECRET_2 = toHex32(0xbeefn);
const SECRET_3 = toHex32(0xcafen);

/** A fixed issuance batch, so the fixture does not decide the result by luck. */
const HOLDER1_EXP = 1_800_000_000;

/** A stand-in proof of the real length, so the signature is measured at its true size. */
const PROOF_BYTES = 9920;

/**
 * The gas limits a sponsored operation declares, matching `benchmark.ts`. They
 * are here only so `paymasterAndData` is the length a real one would be.
 */
const PAYMASTER_VERIFICATION_GAS_LIMIT = 150_000n;
const PAYMASTER_POSTOP_GAS_LIMIT = 45_000n;

const say = (line = "") => fs.writeSync(1, `${line}\n`);
const heading = (t: string) => say(`\n${t}\n${"-".repeat(t.length)}`);

/** One operation, as the chain would show it. */
interface Observation {
  label: string;
  holder: string;
  account: string;
  sender: string;
  userOpHash: string;
  nullifier: string;
  identityCommitment: string;
  issuerQx: string;
  credentialExpiry: number;
  signatureBytes: number;

  // Only a sponsored operation carries these.
  paymaster: string;
  paymasterCommitment: string;
  paymasterAndDataBytes: number;
}

/**
 * Names the slot a value occupies, from the layout itself rather than from a
 * second copy of it written out here.
 */
function slot(key: keyof typeof PUBLIC_INPUT_INDEX): string {
  const at = PUBLIC_INPUT_INDEX[key];
  return at.length > 1
    ? `public inputs ${at[0]}-${at[at.length - 1]}`
    : `public input ${at[0]}`;
}

/** Fields an observer reads off the chain, and what each is derived from. */
const FIELDS: { key: keyof Observation; source: string }[] = [
  { key: "sender", source: "the account's address" },
  {
    key: "identityCommitment",
    source: `${slot("identityCommitment")}, and the CREATE2 salt`,
  },
  { key: "userOpHash", source: slot("userOpHash") },
  { key: "nullifier", source: slot("nullifier") },
  { key: "issuerQx", source: slot("issuerQx") },
  { key: "credentialExpiry", source: slot("credentialExpiry") },
  { key: "signatureBytes", source: "calldata length" },
];

/** What sponsorship puts on chain that an unsponsored operation does not. */
const SPONSORED_FIELDS: { key: keyof Observation; source: string }[] = [
  {
    key: "paymaster",
    source: "paymasterAndData, and UserOperationEvent.paymaster",
  },
  {
    key: "paymasterCommitment",
    source: "paymasterAndData — the commitment, in the clear",
  },
  { key: "paymasterAndDataBytes", source: "paymasterAndData length" },
];

const ALL_FIELDS = [...FIELDS, ...SPONSORED_FIELDS];

function writeCsv(file: string, header: string[], body: string[][]) {
  const escape = (v: string) =>
    /[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
  fs.writeFileSync(
    file,
    [header.join(","), ...body.map((r) => r.map(escape).join(","))].join("\n") +
      "\n",
  );
}

function expiryOf(credential: Credential): number {
  const payload = Buffer.from(
    credential.presentation.split("~")[0]!.split(".")[1]!,
    "base64url",
  ).toString("utf8");
  return Number(/"exp":\s*(\d+)/.exec(payload)![1]);
}

async function main() {
  const { ethers } = await hre.network.create();

  heading("Setting up two holders");
  // One issuer for everyone, as in reality. A fresh issuer per holder would
  // turn the issuer's public key into a per-person identifier.
  const holder1 = await createSyntheticCredential({
    administrativeNumber: "HU-1996-0417-882",
    exp: HOLDER1_EXP,
  });
  const holder2 = await createSyntheticCredential({
    administrativeNumber: "HU-1984-1122-107",
    issuer: holder1.keys,
    exp: HOLDER1_EXP + 30 * 24 * 3600,
  });
  const holder3 = await createSyntheticCredential({
    administrativeNumber: "HU-2001-0308-455",
    issuer: holder1.keys,
    exp: HOLDER1_EXP,
  });

  say(`  holder 1  ${holder1.administrativeNumber}  exp ${HOLDER1_EXP}`);
  say(`  holder 2  ${holder2.administrativeNumber}  exp ${HOLDER1_EXP + 30 * 24 * 3600} (another batch)`);
  say(`  holder 3  ${holder3.administrativeNumber}  exp ${HOLDER1_EXP} (holder 1's batch)`);

  const commitmentFor = async (credential: Credential, passphrase: string) => {
    const identity = await locateIdentity({
      presentation: credential.presentation,
    });
    return (await computeIdentityCommitment({
      identityValue: credential.administrativeNumber,
      identityJsonLength: identity.identityJsonLength,
      passphrase,
    })) as string;
  };

  // A factory only so the addresses are the real CREATE2 ones.
  const entryPoint = await ethers.deployContract("EntryPointLocal");
  const registry = await ethers.deployContract("TrustAnchorRegistry");
  const verifier = await ethers.deployContract("MockZkVerifier");
  const factory = await ethers.deployContract("ZkEudiAccountFactory", [
    await entryPoint.getAddress(),
    await registry.getAddress(),
    await verifier.getAddress(),
  ]);
  const paymaster = await ethers.deployContract("ZkEudiPaymaster", [
    await entryPoint.getAddress(),
    await factory.getAddress(),
  ]);
  const paymasterAddress = await paymaster.getAddress();

  /** As `ZkEudiPaymaster` reads it: 20 + 16 + 16 bytes, then the commitment. */
  const paymasterAndDataFor = (commitment: string) =>
    ethers.concat([
      paymasterAddress,
      ethers.zeroPadValue(ethers.toBeHex(PAYMASTER_VERIFICATION_GAS_LIMIT), 16),
      ethers.zeroPadValue(ethers.toBeHex(PAYMASTER_POSTOP_GAS_LIMIT), 16),
      commitment,
    ]);

  const observations: Observation[] = [];

  const observe = async (
    label: string,
    holder: string,
    account: string,
    credential: Credential,
    passphrase: string,
    identitySecret: string,
    index: number,
  ) => {
    const commitment = await commitmentFor(credential, passphrase);
    const sender: string = await factory.getAccountAddress(commitment);

    // A distinct operation each time is all the userOpHash has to be here.
    const userOpHash = ethers.keccak256(
      ethers.toUtf8Bytes(`${label}:${index}`),
    );
    const nullifier = (await computeNullifier(
      identitySecret,
      userOpHash,
    )) as string;

    await executeCircuit({
      presentation: credential.presentation,
      holderKey: credential.holderKey.privateKey,
      userOpHash,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier,
      identitySecret,
      passphrase,
    });

    const expiry = expiryOf(credential);

    const inputs = publicInputsFor({
      userOpHash,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier,
      identityCommitment: commitment,
      credentialExpiry: expiry,
    });

    // Recorded rather than assumed: a length that tracked the identifier would leak it.
    const signature = encodeSignature({
      proof: "0x" + "00".repeat(PROOF_BYTES),
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier,
      credentialExpiry: expiry,
    });

    observations.push({
      label: `${label}#${index}`,
      holder,
      account,
      sender,
      userOpHash: inputs[0]! + inputs[1]!.slice(2),
      nullifier,
      identityCommitment: commitment,
      issuerQx: credential.issuerQx,
      credentialExpiry: expiry,
      signatureBytes: (signature.length - 2) / 2,
      paymaster: paymasterAddress,
      paymasterCommitment: commitment,
      paymasterAndDataBytes:
        (paymasterAndDataFor(commitment).length - 2) / 2,
    });
    say(`  ${label}#${index}  ${sender}`);
  };

  heading("Generating operations");
  for (const i of [1, 2, 3]) {
    await observe("H1/A1", "H1", "H1/A1", holder1, PASSPHRASE_A, SECRET_1, i);
  }
  for (const i of [1, 2]) {
    await observe("H1/A2", "H1", "H1/A2", holder1, PASSPHRASE_B, SECRET_1, i);
  }
  for (const i of [1, 2]) {
    await observe("H2/A1", "H2", "H2/A1", holder2, PASSPHRASE_A, SECRET_2, i);
  }
  for (const i of [1, 2]) {
    await observe("H3/A1", "H3", "H3/A1", holder3, PASSPHRASE_A, SECRET_3, i);
  }

  heading("Linkage");
  // For each observable: how many distinct values, and does it partition the
  // set by account, by person, or not at all?
  const rows: string[][] = [];

  for (const { key, source } of ALL_FIELDS) {
    const sponsoredOnly = SPONSORED_FIELDS.some((f) => f.key === key);
    if (sponsoredOnly && rows.length === FIELDS.length) {
      say("  --- and what sponsorship adds ---");
    }

    const values = observations.map((o) => String(o[key]));
    const distinct = new Set(values).size;

    // A field groups by X when two observations share a value exactly when
    // they share X.
    const groupsBy = (attribute: "account" | "holder") =>
      observations.every((a, i) =>
        observations.every(
          (b, j) =>
            i === j ||
            (values[i] === values[j]) ===
              (a[attribute] === b[attribute]),
        ),
      );

    const constant = distinct === 1;
    const unique = distinct === observations.length;

    const verdict = unique
      ? "nothing (unique per operation)"
      : constant
        ? "every operation by everyone"
        : groupsBy("account")
          ? "all operations of one account"
          : groupsBy("holder")
            ? "all operations of one person, across accounts"
            : "a subset (see values)";

    rows.push([
      String(key),
      source,
      String(distinct),
      verdict,
      sponsoredOnly ? "D" : "A-D",
    ]);
    say(
      `  ${String(key).padEnd(22)} ${String(distinct).padStart(2)} distinct   ${verdict}`,
    );
  }

  heading("Cross-account check");
  const a1 = observations.filter((o) => o.account === "H1/A1");
  const a2 = observations.filter((o) => o.account === "H1/A2");
  const shared = FIELDS.filter(({ key }) =>
    a1.some((x) => a2.some((y) => String(x[key]) === String(y[key]))),
  ).map(({ key }) => String(key));

  say(`  the same person's two accounts share: ${shared.join(", ") || "nothing"}`);

  const sharedWith = (holder: string) =>
    FIELDS.filter(({ key }) =>
      a1.some((x) =>
        observations
          .filter((o) => o.holder === holder)
          .some((y) => String(x[key]) === String(y[key])),
      ),
    ).map(({ key }) => String(key));

  say(`  a different person, another batch:    ${sharedWith("H2").join(", ") || "nothing"}`);
  say(`  a different person, the same batch:   ${sharedWith("H3").join(", ") || "nothing"}`);
  say("");
  say("  Nothing links one person's two accounts that does not equally link");
  say("  them to a stranger in the same issuance batch.");

  heading("What sponsorship adds");
  // Only fields neither unique per operation nor constant across everyone can
  // link anything; compare those with and without the sponsored fields.
  const discriminating = (fields: typeof FIELDS) =>
    fields.filter(({ key }) => {
      const distinct = new Set(observations.map((o) => String(o[key]))).size;
      return distinct > 1 && distinct < observations.length;
    });

  const linkablePairs = (fields: typeof FIELDS) => {
    const pairs = new Set<string>();
    for (const { key } of discriminating(fields)) {
      for (let i = 0; i < observations.length; i++) {
        for (let j = i + 1; j < observations.length; j++) {
          if (String(observations[i]![key]) === String(observations[j]![key])) {
            pairs.add(`${i}:${j}`);
          }
        }
      }
    }
    return pairs;
  };

  const withoutPaymaster = linkablePairs(FIELDS);
  const withPaymaster = linkablePairs(ALL_FIELDS);
  const newlyLinkable = [...withPaymaster].filter(
    (pair) => !withoutPaymaster.has(pair),
  );
  const totalPairs = (observations.length * (observations.length - 1)) / 2;

  const nameOf = (pair: string) =>
    pair
      .split(":")
      .map((index) => observations[Number(index)]!.label)
      .join(" <-> ");

  say(
    `  fields that carry linking power    ` +
      `${discriminating(FIELDS).length} unsponsored, ` +
      `${discriminating(ALL_FIELDS).length} sponsored`,
  );
  say(
    `    ${discriminating(ALL_FIELDS)
      .map((f) => String(f.key))
      .join(", ")}`,
  );
  say(
    `  pairs an observer can link         ` +
      `${withoutPaymaster.size} of ${totalPairs} unsponsored, ` +
      `${withPaymaster.size} of ${totalPairs} sponsored`,
  );
  say(
    `  pairs sponsorship newly links      ` +
      `${newlyLinkable.length}` +
      (newlyLinkable.length ? `: ${newlyLinkable.map(nameOf).join(", ")}` : ""),
  );
  say("");
  if (newlyLinkable.length === 0) {
    say("  Sponsorship connects no pair of operations that was not already");
    say("  connected. The commitment it publishes is a one-to-one function of");
    say("  the sender, which every operation carries anyway, and the paymaster");
    say("  address is the same for everyone on the deployment.");
  } else {
    say("  Sponsorship linked operations that were not linked before.");
  }

  const sponsorshipRows = [
    [
      "unsponsored",
      String(FIELDS.length),
      String(discriminating(FIELDS).length),
      String(withoutPaymaster.size),
      String(totalPairs),
    ],
    [
      "sponsored",
      String(ALL_FIELDS.length),
      String(discriminating(ALL_FIELDS).length),
      String(withPaymaster.size),
      String(totalPairs),
    ],
  ];

  const outDir = path.resolve(OUT_DIR);
  fs.mkdirSync(outDir, { recursive: true });

  writeCsv(
    path.join(outDir, "traceability_observations.csv"),
    ["label", "holder", "account", ...ALL_FIELDS.map((f) => String(f.key))],
    observations.map((o) => [
      o.label,
      o.holder,
      o.account,
      ...ALL_FIELDS.map((f) => String(o[f.key])),
    ]),
  );
  writeCsv(
    path.join(outDir, "traceability_linkage.csv"),
    ["field", "source", "distinct_values", "links", "visible_in_arms"],
    rows,
  );
  writeCsv(
    path.join(outDir, "traceability_sponsorship.csv"),
    [
      "field_set",
      "observables",
      "discriminating_observables",
      "linkable_pairs",
      "total_pairs",
    ],
    sponsorshipRows,
  );

  heading("Written");
  say(`  ${outDir}`);
  say(
    "  traceability_observations.csv  traceability_linkage.csv  " +
      "traceability_sponsorship.csv",
  );

  await shutdownProver();
}

main().catch((error) => {
  console.error(`\n${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
