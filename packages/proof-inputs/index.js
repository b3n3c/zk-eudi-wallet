import { BarretenbergSync } from "@aztec/bb.js";
import { argon2idAsync } from "@noble/hashes/argon2";

/**
 * Circuit input format. Must agree with eudi_zkp/src/main.nr,
 * ZkEudiSmartAccount.publicInputsFor and frontend/src/pidCredential.ts.
 *
 * Runs in Node and in the browser: no `Buffer`, no `node:` imports.
 */

export const PUBLIC_INPUT_COUNT = 9;

/** Order of the BN254 scalar field. Every public input must be below this. */
export const BN254_FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** Fixed width of the circuit's JWS signing-input buffer. */
export const SIGNING_INPUT_LEN = 3072;

/** SD-JWT salts are 128 bits, which is 22 unpadded base64url characters. */
export const SALT_B64_LEN = 22;

/** A SHA-256 digest base64url-encodes to 43 characters. */
export const SD_ENTRY_LEN = 43;

/** Must match `EXP_WINDOW_LEN` and `EXP_DIGITS_MAX` in the circuit. */
export const EXP_WINDOW_LEN = 24;
export const EXP_WINDOW_B64_LEN = 32;
export const EXP_DIGITS_MAX = 12;

/**
 * Window taken from the payload JSON around the `_sd` digest. A multiple of 3,
 * wide enough for the 43-character digest plus two bytes of slack either side.
 */
export const SD_WINDOW_LEN = 45;
export const SD_WINDOW_B64_LEN = 60;

/**
 * The claim a wallet's address is derived from. The EUDI PID rulebook defines
 * it as unique per provider; nothing about a credential's encoding can serve
 * instead, since salts and signatures change when a PID is re-issued.
 */
export const IDENTITY_CLAIM = "personal_administrative_number";

/** Must match `IDENTITY_JSON_MAX` and `IDENTITY_VALUE_MAX` in the circuit. */
export const IDENTITY_JSON_MAX = 96;
export const IDENTITY_VALUE_MAX = 31;

/** Must match the `KB_*` and `CNF_*` globals in the circuit. */
export const CNF_WINDOW_LEN = 54;
export const CNF_WINDOW_B64_LEN = 72;
export const KB_HEADER_JSON = '{"typ":"kb+jwt","alg":"ES256"}';
export const KB_INPUT_LEN = 448;
export const KB_AUD_MAX = 96;
export const KB_IAT_DIGITS = 10;
export const PRESENTATION_LEN = 3072;

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const P256_N = BigInt(
  "0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function utf8ToBytes(text) {
  return textEncoder.encode(text);
}

export function bytesToUtf8(bytes) {
  return textDecoder.decode(bytes);
}

export function bytesToHex(bytes) {
  let hex = "0x";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

export function hexToBytes(hex) {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error("odd-length hex string");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Unpadded base64url, the only variant JOSE and SD-JWT use. */
export function base64UrlEncode(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    const n = (b0 << 16) | ((b1 ?? 0) << 8) | (b2 ?? 0);

    out += B64URL[(n >> 18) & 63] + B64URL[(n >> 12) & 63];
    if (b1 !== undefined) out += B64URL[(n >> 6) & 63];
    if (b2 !== undefined) out += B64URL[n & 63];
  }
  return out;
}

export function base64UrlDecode(text) {
  const out = new Uint8Array(Math.floor((text.length * 3) / 4));
  let bits = 0;
  let value = 0;
  let index = 0;

  for (const char of text) {
    const digit = B64URL.indexOf(char);
    if (digit < 0) throw new Error(`not base64url: ${char}`);
    value = (value << 6) | digit;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[index++] = (value >> bits) & 0xff;
    }
  }
  return out.subarray(0, index);
}

/**
 * SHA-256 via WebCrypto. `crypto.subtle` only exists in a secure context,
 * which over plain HTTP means localhost and nothing else.
 */
export async function sha256(bytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "WebCrypto (crypto.subtle) is unavailable, so this page cannot hash. " +
        "It requires a secure context: HTTPS, or an origin the browser treats " +
        "as local. If you are on http://10.0.2.2:3000 from an Android " +
        "emulator, forward the port instead so the origin is localhost:\n" +
        "  adb reverse tcp:3000 tcp:3000 && adb reverse tcp:8545 tcp:8545",
    );
  }
  return new Uint8Array(await subtle.digest("SHA-256", bytes));
}

function toBigInt(value) {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") return BigInt(value);
  if (value instanceof Uint8Array) return toBigInt(bytesToHex(value));
  if (typeof value === "string") {
    return BigInt(value.startsWith("0x") ? value : "0x" + value);
  }
  throw new TypeError(`cannot read ${typeof value} as a field element`);
}

/** 0x-prefixed, 32-byte, lower-case hex. */
export function toHex32(value) {
  return "0x" + toBigInt(value).toString(16).padStart(64, "0");
}

/** Big-endian 32 bytes, the form bb.js wants for field arguments. */
export function toFieldBytes(value) {
  return hexToBytes(toHex32(value));
}

/**
 * Splits a 32-byte value into high and low 128-bit limbs. A bytes32 does not
 * fit in a BN254 field element; the circuit range-checks each limb back to
 * 16 bytes, which makes the split injective.
 */
export function splitLimbs(value) {
  const v = toBigInt(value);
  if (v >= 1n << 256n) throw new RangeError("value does not fit in 32 bytes");
  return [toHex32(v >> 128n), toHex32(v & ((1n << 128n) - 1n))];
}

export function joinLimbs(hi, lo) {
  return toHex32((toBigInt(hi) << 128n) | toBigInt(lo));
}

/**
 * Public-input slot of each named value. Values wider than a BN254 field
 * element travel as two 128-bit limbs and name two slots.
 */
export const PUBLIC_INPUT_INDEX = Object.freeze({
  userOpHash: [0, 1],
  issuerQx: [2, 3],
  issuerQy: [4, 5],
  nullifier: [6],
  identityCommitment: [7],
  credentialExpiry: [8],
});

/** The public-input vector in circuit order; mirrors `ZkEudiSmartAccount.publicInputsFor`. */
export function publicInputsFor({
  userOpHash,
  issuerQx,
  issuerQy,
  nullifier,
  identityCommitment,
  credentialExpiry,
}) {
  return [
    ...splitLimbs(userOpHash),
    ...splitLimbs(issuerQx),
    ...splitLimbs(issuerQy),
    toHex32(nullifier),
    toHex32(identityCommitment),
    toHex32(credentialExpiry),
  ];
}

/**
 * Splits an SD-JWT VC presentation, `<issuer-JWT>~<disclosure>~...~<KB-JWT>`,
 * into the pieces the circuit needs.
 */
export function parseSdJwtVc(presentation) {
  const [issuerJwt, ...rest] = presentation.trim().split("~");
  const parts = issuerJwt.split(".");
  if (parts.length !== 3) {
    throw new Error("issuer-signed JWT is not three dot-separated segments");
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  const header = JSON.parse(bytesToUtf8(base64UrlDecode(headerB64)));

  if (header.alg !== "ES256") {
    throw new Error(
      `credential is signed with ${header.alg}; the circuit only verifies ES256 (P-256)`,
    );
  }

  const signature = base64UrlDecode(signatureB64);
  if (signature.length !== 64) {
    throw new Error(
      `expected a 64-byte raw ES256 signature, got ${signature.length} bytes`,
    );
  }

  // A trailing "~" means "no key-binding JWT", so the last element may be "".
  const entries = rest.filter((entry) => entry.length > 0);
  const lastLooksLikeKbJwt = entries.at(-1)?.includes(".") ?? false;
  const disclosures = lastLooksLikeKbJwt ? entries.slice(0, -1) : entries;
  const keyBindingJwt = lastLooksLikeKbJwt ? entries.at(-1) : undefined;

  // What the KB-JWT's `sd_hash` commits to: the presentation up to and
  // including the last `~`. Taken from the original bytes, not reassembled.
  const trimmed = presentation.trim();
  const lastTilde = trimmed.lastIndexOf("~");
  const sdHashInput =
    lastTilde >= 0 ? trimmed.slice(0, lastTilde + 1) : undefined;

  return {
    header,
    signingInput: utf8ToBytes(`${headerB64}.${payloadB64}`),
    payloadStart: headerB64.length + 1,
    payloadJson: base64UrlDecode(payloadB64),
    payload: JSON.parse(bytesToUtf8(base64UrlDecode(payloadB64))),
    signature,
    disclosures,
    keyBindingJwt,
    sdHashInput,
  };
}

/** Digest of a disclosure exactly as it appears in the payload's `_sd` array. */
export async function sdEntryFor(disclosureB64) {
  return base64UrlEncode(await sha256(utf8ToBytes(disclosureB64)));
}

function indexOfSubsequence(haystack, needle) {
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

/**
 * Checks that the base64url encoding of a 3-aligned payload window appears
 * verbatim in the signing input at the 4-aligned offset it implies.
 */
function assertWindowEncoded(parsed, window, windowIndex, windowB64Len, label) {
  const encoded = base64UrlEncode(window);
  const actual = bytesToUtf8(
    parsed.signingInput.subarray(windowIndex, windowIndex + windowB64Len),
  );
  if (encoded !== actual) {
    throw new Error(`${label} window alignment is wrong; the credential is malformed`);
  }
}

/**
 * Where a disclosure's digest sits inside the base64url-encoded payload.
 *
 * Back up to the nearest 3-aligned offset, take a 45-byte window, and its
 * encoding lands at a 4-aligned offset of the payload segment.
 */
function locateSdWindow(parsed, sdEntry) {
  const digestOffset = indexOfSubsequence(parsed.payloadJson, utf8ToBytes(sdEntry));
  if (digestOffset < 0) {
    throw new Error("the disclosure digest is not in the credential's _sd array");
  }

  const align = digestOffset % 3;
  const windowStart = digestOffset - align;
  if (windowStart + SD_WINDOW_LEN > parsed.payloadJson.length) {
    throw new Error("the _sd digest sits too close to the end of the payload");
  }

  const window = parsed.payloadJson.subarray(
    windowStart,
    windowStart + SD_WINDOW_LEN,
  );
  const windowIndex = parsed.payloadStart + (windowStart / 3) * 4;

  assertWindowEncoded(parsed, window, windowIndex, SD_WINDOW_B64_LEN, "base64");

  const prefix = new Uint8Array(2);
  const suffix = new Uint8Array(2);
  prefix.set(window.subarray(0, align));
  suffix.set(window.subarray(align + SD_ENTRY_LEN));

  return { windowIndex, align, prefix, suffix };
}

/**
 * A 3-aligned payload window covering `[memberStart, memberEnd)`. Near the end
 * of the payload the window must slide left, so the interval is solved, not clamped.
 */
function solveWindow(parsed, memberStart, memberEnd, windowLen, windowB64Len, label) {
  if (parsed.payloadJson.length < windowLen) {
    throw new Error(`payload is shorter than the ${label} window`);
  }

  // w must satisfy: w <= memberStart, w + LEN <= payloadLen, memberEnd <= w + LEN.
  const lowest = Math.max(0, memberEnd - windowLen);
  const highest = Math.min(memberStart, parsed.payloadJson.length - windowLen);
  const lo = Math.ceil(lowest / 3) * 3;
  const hi = Math.floor(highest / 3) * 3;
  if (lo > hi) {
    throw new Error(
      `the ${label} member (${memberEnd - memberStart} bytes at offset ` +
        `${memberStart} of ${parsed.payloadJson.length}) cannot be covered by a ` +
        `3-aligned ${windowLen}-byte window. That happens when it ends inside ` +
        `the base64 encoding's partial tail group at the end of the payload.`,
    );
  }

  const windowStart = hi;
  const windowIndex = parsed.payloadStart + (windowStart / 3) * 4;
  const window = parsed.payloadJson.slice(windowStart, windowStart + windowLen);

  assertWindowEncoded(parsed, window, windowIndex, windowB64Len, label);

  return { window, windowIndex, memberOffset: memberStart - windowStart };
}

/**
 * Finds the credential's `exp` in the issuer-signed payload.
 *
 * @throws if absent: reading "no expiry" as "never expires" would be unsafe.
 */
export function locateExpiry(parsed) {
  const payload = bytesToUtf8(parsed.payloadJson);

  // Anchored on a member boundary, so `"exp"` inside some value cannot match.
  const match = /([,{])\s*"exp"\s*:\s*(\d+)\s*([,}])/.exec(payload);
  if (!match) {
    throw new Error(
      `the credential has no "exp" claim, so its expiry cannot be proved. ` +
        `The circuit requires one: an unbounded credential would never stop ` +
        `working.`,
    );
  }

  const [, open, digits, close] = match;

  // The circuit rebuilds exactly one of two spacings.
  const compact = `${open}"exp":${digits}${close}`;
  const spaced = `${open} "exp": ${digits}${close}`;
  const actual = payload.slice(match.index, match.index + match[0].length);
  const isSpaced = actual === spaced;
  if (!isSpaced && actual !== compact) {
    throw new Error(
      `the "exp" member is not in a form the circuit reads.` +
        `\n  compact: ${compact}` +
        `\n  spaced:  ${spaced}` +
        `\n  actual:  ${actual}`,
    );
  }
  if (digits.length > EXP_DIGITS_MAX) {
    throw new Error(`"exp" has ${digits.length} digits; the circuit takes ${EXP_DIGITS_MAX}`);
  }

  const memberStart = match.index;
  const { window, windowIndex, memberOffset } = solveWindow(
    parsed,
    memberStart,
    memberStart + match[0].length,
    EXP_WINDOW_LEN,
    EXP_WINDOW_B64_LEN,
    '"exp"',
  );

  return {
    value: Number(digits),
    digits: Uint8Array.from(
      Array.from({ length: EXP_DIGITS_MAX }, (_, i) =>
        i < digits.length ? digits.charCodeAt(i) : 0,
      ),
    ),
    digitCount: digits.length,
    spaced: isSpaced,
    window,
    windowIndex,
    memberOffset,
    openDelimiter: open.charCodeAt(0),
    closeDelimiter: close.charCodeAt(0),
  };
}

/** One `cnf.jwk` coordinate, and where the member naming it sits. */
function locateCoordinate(parsed, payload, cnfAt, name) {
  const match = new RegExp(`"${name}"(\\s*):(\\s*)"([A-Za-z0-9_-]{43})"`).exec(
    payload.slice(cnfAt),
  );
  if (!match) {
    throw new Error(
      `the credential's "cnf" claim has no "${name}" coordinate, so the wallet ` +
        `key it was issued to cannot be recovered. The circuit reads a P-256 ` +
        `JWK; an mdoc-style COSE key would need a different shape.`,
    );
  }

  // The circuit rebuilds `"x": "…"` or `"x":"…"` and nothing else.
  const spaced = match[2] === " ";
  if (match[1] !== "" || (match[2] !== "" && match[2] !== " ")) {
    throw new Error(
      `the "cnf" JWK's "${name}" member is not in a form the circuit reads ` +
        `(unexpected whitespace around the colon)`,
    );
  }

  const memberStart = cnfAt + match.index;
  const window = solveWindow(
    parsed,
    memberStart,
    memberStart + match[0].length,
    CNF_WINDOW_LEN,
    CNF_WINDOW_B64_LEN,
    `cnf.${name}`,
  );

  const coordinate = base64UrlDecode(match[3]);
  if (coordinate.length !== 32) {
    throw new Error(`"cnf" coordinate ${name} is ${coordinate.length} bytes, not 32`);
  }

  return { coordinate, spaced, ...window };
}

/**
 * Everything the circuit needs to prove the wallet authorised this operation:
 * the `cnf` key inside the issuer-signed payload and the rebuilt KB-JWT claims.
 * `sd_hash` is always checked here; the circuit checks it only with `CHECK_SD_HASH`.
 *
 * @throws if the presentation carries no key-binding JWT.
 */
export async function locateKeyBinding(parsed) {
  if (!parsed.keyBindingJwt) {
    throw new Error(
      `the presentation carries no key-binding JWT, so there is nothing to ` +
        `prove the wallet holding this credential is the one presenting it. ` +
        `A PID with a "cnf" claim should always be presented with one; a ` +
        `verifier that strips it has removed the holder binding.`,
    );
  }

  const segments = parsed.keyBindingJwt.split(".");
  if (segments.length !== 3) {
    throw new Error("the key-binding JWT is not three dot-separated segments");
  }
  const [headerB64, payloadB64, signatureB64] = segments;

  const headerJson = bytesToUtf8(base64UrlDecode(headerB64));
  if (headerJson !== KB_HEADER_JSON) {
    throw new Error(
      `the key-binding JWT's header is not the form the circuit asserts.` +
        `\n  expected: ${KB_HEADER_JSON}` +
        `\n  actual:   ${headerJson}`,
    );
  }

  const kbPayloadJson = bytesToUtf8(base64UrlDecode(payloadB64));
  const kb = JSON.parse(kbPayloadJson);

  const iat = String(kb.iat ?? "");
  if (!/^\d{10}$/.test(iat)) {
    throw new Error(
      `the key-binding JWT's "iat" is ${JSON.stringify(kb.iat)}; the circuit ` +
        `is built for a ten-digit unix timestamp`,
    );
  }
  if (typeof kb.nonce !== "string" || !/^[0-9a-f]{64}$/.test(kb.nonce)) {
    throw new Error(
      `the key-binding JWT's "nonce" is not 64 lower-case hex characters. The ` +
        `circuit requires it to be the userOperation hash, which is what binds ` +
        `the wallet's signature to this transaction.`,
    );
  }
  if (typeof kb.aud !== "string" || kb.aud.length > KB_AUD_MAX) {
    throw new Error(
      `the key-binding JWT's "aud" is missing or longer than ${KB_AUD_MAX} bytes`,
    );
  }
  if (typeof kb.sd_hash !== "string" || kb.sd_hash.length !== SD_ENTRY_LEN) {
    throw new Error(`the key-binding JWT's "sd_hash" is not ${SD_ENTRY_LEN} characters`);
  }

  // The circuit rebuilds exactly this serialisation.
  const rebuilt =
    `{"iat":${iat},"nonce":"${kb.nonce}","aud":${JSON.stringify(kb.aud)},` +
    `"sd_hash":"${kb.sd_hash}"}`;
  if (rebuilt !== kbPayloadJson) {
    throw new Error(
      `the key-binding JWT is not serialised the way the circuit rebuilds it.` +
        `\n  expected: ${rebuilt}` +
        `\n  actual:   ${kbPayloadJson}`,
    );
  }

  if (parsed.sdHashInput === undefined) {
    throw new Error("the presentation has no `~`, so sd_hash covers nothing");
  }
  const computed = base64UrlEncode(await sha256(utf8ToBytes(parsed.sdHashInput)));
  if (computed !== kb.sd_hash) {
    throw new Error(
      `the key-binding JWT's sd_hash does not cover this presentation, so the ` +
        `two were not produced together.\n  expected: ${computed}\n  actual:   ${kb.sd_hash}`,
    );
  }

  const payload = bytesToUtf8(parsed.payloadJson);
  const cnfAt = payload.indexOf('"cnf"');
  if (cnfAt < 0) {
    throw new Error(
      `the credential has no "cnf" claim, so the issuer bound it to no wallet ` +
        `key and holder binding cannot be proved.`,
    );
  }

  const x = locateCoordinate(parsed, payload, cnfAt, "x");
  const y = locateCoordinate(parsed, payload, cnfAt, "y");
  if (x.spaced !== y.spaced) {
    throw new Error('the "cnf" JWK mixes spaced and compact members');
  }

  const signature = base64UrlDecode(signatureB64);
  if (signature.length !== 64) {
    throw new Error(
      `the key-binding JWT's signature is ${signature.length} bytes; ES256 is 64`,
    );
  }

  const signingInput = utf8ToBytes(`${headerB64}.${payloadB64}`);
  const aud = utf8ToBytes(kb.aud);

  return {
    holderQx: x.coordinate,
    holderQy: y.coordinate,
    cnfX: x,
    cnfY: y,
    cnfSpaced: x.spaced,
    /** Raw r||s, low-s normalised on the way into the circuit. */
    signature,
    signingInput,
    signingInputLength: signingInput.length,
    iat: utf8ToBytes(iat),
    aud,
    audLength: aud.length,
    sdHash: utf8ToBytes(kb.sd_hash),
    nonce: kb.nonce,
    presentation: utf8ToBytes(parsed.sdHashInput),
    presentationLength: parsed.sdHashInput.length,
  };
}

/**
 * Finds the identity disclosure and where its digest sits in the signed payload.
 * The administrative number has no fixed length, so the circuit takes the
 * disclosure JSON as a witness and authenticates it by its digest.
 */
export async function locateIdentity({ presentation }) {
  const parsed = parseSdJwtVc(presentation);

  let match;
  for (const disclosureB64 of parsed.disclosures) {
    const decoded = JSON.parse(bytesToUtf8(base64UrlDecode(disclosureB64)));
    if (Array.isArray(decoded) && decoded[1] === IDENTITY_CLAIM) {
      match = { disclosureB64, decoded };
      break;
    }
  }
  if (!match) {
    const disclosed = parsed.disclosures
      .map((d) => {
        try {
          return JSON.parse(bytesToUtf8(base64UrlDecode(d)))[1];
        } catch {
          return "?";
        }
      })
      .join(", ");
    throw new Error(
      `the wallet did not disclose ${IDENTITY_CLAIM}, which is what this ` +
        `wallet's address is derived from.\n  disclosed: ${disclosed}\n` +
        `  If your PID carries no administrative number, the issuer left it ` +
        `unset and another stable claim has to be chosen.`,
    );
  }

  const [saltB64, , value] = match.decoded;
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${IDENTITY_CLAIM} is ${JSON.stringify(value)}, not a string`);
  }
  if (value.length > IDENTITY_VALUE_MAX) {
    throw new Error(
      `${IDENTITY_CLAIM} is ${value.length} characters; the circuit packs at ` +
        `most ${IDENTITY_VALUE_MAX} into one field element`,
    );
  }
  if (saltB64.length !== SALT_B64_LEN) {
    throw new Error(
      `salt is ${saltB64.length} base64url characters; the circuit is compiled ` +
        `for ${SALT_B64_LEN}`,
    );
  }

  const jsonBytes = base64UrlDecode(match.disclosureB64);
  if (jsonBytes.length > IDENTITY_JSON_MAX) {
    throw new Error(
      `the disclosure is ${jsonBytes.length} bytes; the circuit is compiled ` +
        `for ${IDENTITY_JSON_MAX}`,
    );
  }

  // The circuit only accepts the two serialisations it can locate fields in.
  const actualJson = bytesToUtf8(jsonBytes);
  const compact = `["${saltB64}","${IDENTITY_CLAIM}","${value}"]`;
  const spaced = `["${saltB64}", "${IDENTITY_CLAIM}", "${value}"]`;
  const isSpaced = actualJson === spaced;
  if (!isSpaced && actualJson !== compact) {
    throw new Error(
      `the identity disclosure is not in a form the circuit reads.` +
        `\n  compact: ${compact}` +
        `\n  spaced:  ${spaced}` +
        `\n  actual:  ${actualJson}`,
    );
  }

  const window = locateSdWindow(parsed, await sdEntryFor(match.disclosureB64));

  const padded = new Uint8Array(IDENTITY_JSON_MAX);
  padded.set(jsonBytes);

  return {
    ...parsed,
    saltB64,
    identityValue: value,
    identityJson: padded,
    identityJsonLength: jsonBytes.length,
    spaced: isSpaced,
    windowIndex: window.windowIndex,
    windowAlign: window.align,
    windowPrefix: window.prefix,
    windowSuffix: window.suffix,
  };
}

/**
 * OWASP's minimum Argon2id configuration: 19 MiB, two passes, one lane.
 * Kept modest because the same browser tab also holds the proving backend.
 */
export const PASSPHRASE_KDF = { t: 2, m: 19456, p: 1, dkLen: 32 };

/**
 * Stretches a holder's passphrase into a field element with Argon2id, salted by
 * their identifier so no precomputed table serves two people. Deterministic, so
 * the address can be re-derived on any device.
 */
export async function passphraseToField(text, identityValue, options = {}) {
  const key = await argon2idAsync(
    text,
    `zk-eudi-wallet:passphrase:v2:${identityValue}`,
    {
      ...PASSPHRASE_KDF,
      // Yields to the event loop so a browser tab keeps painting. Ignored in Node.
      asyncTick: options.asyncTick ?? 20,
    },
  );

  // Masked to 248 bits so the result is always inside BN254.
  return toHex32(BigInt(bytesToHex(key)) >> 8n);
}

/**
 * The identity as the circuit packs it: ASCII, big-endian, one field element.
 * Must agree byte for byte with `identity_from_disclosure`.
 */
export function packIdentity(value) {
  let packed = 0n;
  for (const byte of utf8ToBytes(value)) packed = packed * 256n + BigInt(byte);
  return packed;
}

function padTo(bytes, length) {
  if (bytes.length > length) {
    throw new Error(
      `value is ${bytes.length} bytes but the circuit is compiled for ${length}`,
    );
  }
  const padded = new Uint8Array(length);
  padded.set(bytes);
  return padded;
}

/**
 * Folds an ECDSA signature into the lower half of the `s` range: Noir rejects
 * `s > n/2`, while issuers emit either half. `(r, n - s)` is the same signature.
 */
function normaliseLowS(signature) {
  if (signature.length !== 64) return signature;

  let s = 0n;
  for (let i = 32; i < 64; i++) s = (s << 8n) | BigInt(signature[i]);
  if (s <= P256_N / 2n) return signature;

  const folded = P256_N - s;
  const out = Uint8Array.from(signature);
  for (let i = 63; i >= 32; i--) {
    out[i] = Number((folded >> BigInt((63 - i) * 8)) & 0xffn);
  }
  return out;
}

/** The named inputs `Noir.execute` expects. */
function circuitInputsFor({
  userOpHash,
  issuerQx,
  issuerQy,
  nullifier,
  identitySecret,
  signature,
  signingInput,
  payloadStart,
  spaced,
  identityCommitment,
  credentialExpiry,
  expiry,
  passphrase,
  identityJson,
  identityJsonLength,
  idWindowIndex,
  idWindowAlign,
  idWindowPrefix,
  idWindowSuffix,
  keyBinding,
}) {
  const [user_op_hash_hi, user_op_hash_lo] = splitLimbs(userOpHash);

  // Checked here so the failure names the cause; inside witness generation it
  // would surface as a byte mismatch in a rebuilt JSON string.
  const expectedNonce = toHex32(userOpHash).slice(2);
  if (keyBinding.nonce !== expectedNonce) {
    throw new Error(
      `the key-binding JWT commits to nonce ${keyBinding.nonce}, but this ` +
        `userOperation hashes to ${expectedNonce}.\n  The wallet has to be asked ` +
        `for a presentation whose nonce is the operation hash, which means ` +
        `building and hashing the operation before requesting the credential. ` +
        `Otherwise the holder consented to some other request.`,
    );
  }
  const [issuer_qx_hi, issuer_qx_lo] = splitLimbs(issuerQx);
  const [issuer_qy_hi, issuer_qy_lo] = splitLimbs(issuerQy);

  return {
    user_op_hash_hi,
    user_op_hash_lo,
    issuer_qx_hi,
    issuer_qx_lo,
    issuer_qy_hi,
    issuer_qy_lo,
    nullifier: toHex32(nullifier),
    identity_secret: toHex32(identitySecret),
    signature: Array.from(normaliseLowS(signature)),
    signing_input: Array.from(padTo(signingInput, SIGNING_INPUT_LEN)),
    signing_input_len: signingInput.length,
    payload_start: payloadStart,
    disclosure_spaced: Boolean(spaced),
    identity_commitment: toHex32(identityCommitment),
    credential_expiry: toHex32(credentialExpiry),
    exp_window: Array.from(expiry.window),
    exp_window_index: expiry.windowIndex,
    exp_member_offset: expiry.memberOffset,
    exp_digits: Array.from(expiry.digits),
    exp_digit_count: expiry.digitCount,
    exp_spaced: Boolean(expiry.spaced),
    exp_open_delimiter: expiry.openDelimiter,
    exp_close_delimiter: expiry.closeDelimiter,
    passphrase: toHex32(passphrase),
    identity_json: Array.from(identityJson),
    identity_json_len: identityJsonLength,
    id_window_index: idWindowIndex,
    id_window_align: idWindowAlign,
    id_window_prefix: Array.from(idWindowPrefix),
    id_window_suffix: Array.from(idWindowSuffix),
    // The holder key is a witness, but not a free one: the circuit requires it
    // to appear inside the payload the issuer signed.
    holder_qx: Array.from(keyBinding.holderQx),
    holder_qy: Array.from(keyBinding.holderQy),
    cnf_x_window: Array.from(keyBinding.cnfX.window),
    cnf_x_window_index: keyBinding.cnfX.windowIndex,
    cnf_x_member_offset: keyBinding.cnfX.memberOffset,
    cnf_y_window: Array.from(keyBinding.cnfY.window),
    cnf_y_window_index: keyBinding.cnfY.windowIndex,
    cnf_y_member_offset: keyBinding.cnfY.memberOffset,
    cnf_spaced: Boolean(keyBinding.cnfSpaced),
    kb_signature: Array.from(normaliseLowS(keyBinding.signature)),
    kb_signing_input: Array.from(padTo(keyBinding.signingInput, KB_INPUT_LEN)),
    kb_signing_input_len: keyBinding.signingInputLength,
    kb_iat: Array.from(padTo(keyBinding.iat, KB_IAT_DIGITS)),
    kb_aud: Array.from(padTo(keyBinding.aud, KB_AUD_MAX)),
    kb_aud_len: keyBinding.audLength,
    kb_sd_hash: Array.from(keyBinding.sdHash),
    presentation: Array.from(padTo(keyBinding.presentation, PRESENTATION_LEN)),
    presentation_len: keyBinding.presentationLength,
  };
}

/**
 * Builds every circuit input for one presentation and one operation. Also
 * returns the credential expiry and the signed bytes, which callers need after
 * the witness exists, so nobody parses the presentation twice.
 */
export async function witnessFor({
  presentation,
  userOpHash,
  issuerQx,
  issuerQy,
  nullifier,
  identitySecret,
  passphrase,
}) {
  // Each of these throws with a precise message if the credential is not in a
  // shape the circuit reads.
  const identity = await locateIdentity({ presentation });
  const expiry = locateExpiry(identity);
  const keyBinding = await locateKeyBinding(identity);

  const identityCommitment = await computeIdentityCommitment({
    identityValue: identity.identityValue,
    identityJsonLength: identity.identityJsonLength,
    passphrase,
  });

  const inputs = circuitInputsFor({
    userOpHash,
    issuerQx,
    issuerQy,
    nullifier,
    identitySecret,
    signature: identity.signature,
    signingInput: identity.signingInput,
    payloadStart: identity.payloadStart,
    spaced: identity.spaced,
    identityCommitment,
    credentialExpiry: expiry.value,
    expiry,
    passphrase,
    identityJson: identity.identityJson,
    identityJsonLength: identity.identityJsonLength,
    idWindowIndex: identity.windowIndex,
    idWindowAlign: identity.windowAlign,
    idWindowPrefix: identity.windowPrefix,
    idWindowSuffix: identity.windowSuffix,
    keyBinding,
  });

  return {
    inputs,
    credentialExpiry: expiry.value,
    signedBytes: {
      signature: identity.signature,
      signingInput: identity.signingInput,
    },
  };
}

let syncApi;

/** Poseidon2 over BN254, the same instance the circuit uses. */
export async function poseidon2(fields) {
  syncApi ??= await BarretenbergSync.new();
  const { hash } = syncApi.poseidon2Hash({ inputs: fields.map(toFieldBytes) });
  return toHex32(hash);
}

/**
 * The nullifier the circuit derives internally:
 *   Poseidon2(identity_secret, userOpHash_hi, userOpHash_lo)
 * The circuit asserts this equality rather than trusting the value.
 */
export async function computeNullifier(identitySecret, userOpHash) {
  const [hi, lo] = splitLimbs(userOpHash);
  return poseidon2([toHex32(identitySecret), hi, lo]);
}

/**
 * The value a wallet's address is derived from:
 * `Poseidon2(identity, disclosureLength, passphrase)`, matching the circuit.
 * The passphrase is what makes it unguessable; it never leaves the browser.
 */
export async function computeIdentityCommitment({
  identityValue,
  identityJsonLength,
  passphrase,
}) {
  return poseidon2([
    toHex32(packIdentity(identityValue)),
    toHex32(identityJsonLength),
    toHex32(passphrase),
  ]);
}
