export type FieldLike = string | bigint | number | Uint8Array;

export declare const PUBLIC_INPUT_COUNT: 9;
export declare const BN254_FR_MODULUS: bigint;
export declare const SIGNING_INPUT_LEN: number;
export declare const SALT_B64_LEN: number;
export declare const SD_ENTRY_LEN: number;
export declare const EXP_WINDOW_LEN: number;
export declare const EXP_WINDOW_B64_LEN: number;
export declare const EXP_DIGITS_MAX: number;
export declare const SD_WINDOW_LEN: number;
export declare const SD_WINDOW_B64_LEN: number;
export declare const IDENTITY_CLAIM: string;
export declare const IDENTITY_JSON_MAX: number;
export declare const IDENTITY_VALUE_MAX: number;
export declare const CNF_WINDOW_LEN: number;
export declare const CNF_WINDOW_B64_LEN: number;
export declare const KB_HEADER_JSON: string;
export declare const KB_INPUT_LEN: number;
export declare const KB_AUD_MAX: number;
export declare const KB_IAT_DIGITS: number;
export declare const PRESENTATION_LEN: number;

export declare function utf8ToBytes(text: string): Uint8Array;
export declare function bytesToUtf8(bytes: Uint8Array): string;
export declare function bytesToHex(bytes: Uint8Array): string;
export declare function hexToBytes(hex: string): Uint8Array;
export declare function base64UrlEncode(bytes: Uint8Array): string;
export declare function base64UrlDecode(text: string): Uint8Array;
export declare function sha256(bytes: Uint8Array): Promise<Uint8Array>;

export declare function toHex32(value: FieldLike): string;
export declare function toFieldBytes(value: FieldLike): Uint8Array;
export declare function splitLimbs(value: FieldLike): [string, string];
export declare function joinLimbs(hi: FieldLike, lo: FieldLike): string;

/** Public-input slot of each named value; limb-split values name two slots. */
export declare const PUBLIC_INPUT_INDEX: Readonly<
  Record<
    | "userOpHash"
    | "issuerQx"
    | "issuerQy"
    | "nullifier"
    | "identityCommitment"
    | "credentialExpiry",
    readonly number[]
  >
>;

export declare function publicInputsFor(parameters: {
  userOpHash: FieldLike;
  issuerQx: FieldLike;
  issuerQy: FieldLike;
  nullifier: FieldLike;
  identityCommitment: FieldLike;
  credentialExpiry: FieldLike;
}): string[];

export interface ParsedSdJwtVc {
  header: Record<string, unknown> & { alg: string; x5c?: string[] };
  /** Exactly the bytes the issuer signed: `<headerB64>.<payloadB64>` as ASCII. */
  signingInput: Uint8Array;
  /** Index of the first byte of the payload segment inside `signingInput`. */
  payloadStart: number;
  payloadJson: Uint8Array;
  payload: Record<string, unknown>;
  /** Raw r||s, 64 bytes. */
  signature: Uint8Array;
  disclosures: string[];
  keyBindingJwt?: string;
  /** What `sd_hash` commits to: the presentation up to the last `~`. */
  sdHashInput?: string;
}

export declare function parseSdJwtVc(presentation: string): ParsedSdJwtVc;
export declare function sdEntryFor(disclosureB64: string): Promise<string>;

export interface LocatedIdentity extends ParsedSdJwtVc {
  /** The disclosure's 22-character base64url salt. */
  saltB64: string;
  /** The administrative number, as the issuer disclosed it. */
  identityValue: string;
  /** The disclosure JSON, right-padded to the circuit's buffer. */
  identityJson: Uint8Array;
  identityJsonLength: number;
  spaced: boolean;
  windowIndex: number;
  windowAlign: number;
  windowPrefix: Uint8Array;
  windowSuffix: Uint8Array;
}

export declare function locateIdentity(parameters: {
  presentation: string;
}): Promise<LocatedIdentity>;

export interface LocatedExpiry {
  /** Seconds since the epoch, as the issuer wrote it. */
  value: number;
  digits: Uint8Array;
  digitCount: number;
  spaced: boolean;
  window: Uint8Array;
  windowIndex: number;
  memberOffset: number;
  openDelimiter: number;
  closeDelimiter: number;
}

/** Finds the credential's `exp` in the signed payload. Throws if absent. */
export declare function locateExpiry(parsed: ParsedSdJwtVc): LocatedExpiry;

/** One `cnf.jwk` coordinate, and where the member naming it sits. */
export interface LocatedCoordinate {
  coordinate: Uint8Array;
  spaced: boolean;
  window: Uint8Array;
  windowIndex: number;
  memberOffset: number;
}

export interface LocatedKeyBinding {
  holderQx: Uint8Array;
  holderQy: Uint8Array;
  cnfX: LocatedCoordinate;
  cnfY: LocatedCoordinate;
  cnfSpaced: boolean;
  /** Raw r||s, 64 bytes. */
  signature: Uint8Array;
  signingInput: Uint8Array;
  signingInputLength: number;
  iat: Uint8Array;
  aud: Uint8Array;
  audLength: number;
  sdHash: Uint8Array;
  /** Hex, no 0x. The caller checks this is the userOperation hash. */
  nonce: string;
  presentation: Uint8Array;
  presentationLength: number;
}

/**
 * Everything the circuit needs to prove the wallet authorised this operation.
 * Throws if the presentation carries no key-binding JWT.
 */
export declare function locateKeyBinding(
  parsed: ParsedSdJwtVc,
): Promise<LocatedKeyBinding>;

/** OWASP's minimum Argon2id configuration: 19 MiB, two passes, one lane. */
export declare const PASSPHRASE_KDF: {
  t: number;
  m: number;
  p: number;
  dkLen: number;
};

/** Stretches a holder's passphrase into a field element, salted by their own identifier. */
export declare function passphraseToField(
  text: string,
  identityValue: string,
  options?: { asyncTick?: number },
): Promise<string>;

/** The identity as the circuit packs it: ASCII, big-endian, one field element. */
export declare function packIdentity(value: string): bigint;

/** The issuer-signed bytes, returned so a failed execution can be diagnosed without re-parsing. */
export interface SignedBytes {
  signature: Uint8Array;
  signingInput: Uint8Array;
}

export interface Witness {
  /** The circuit's parameters, keyed as `main.nr` names them. */
  inputs: Record<string, unknown>;
  /** The credential's own `exp`, as read from the signed payload. */
  credentialExpiry: number;
  signedBytes: SignedBytes;
}

/** Builds everything the circuit needs for one operation over one presentation. */
export declare function witnessFor(parameters: {
  presentation: string;
  userOpHash: FieldLike;
  issuerQx: FieldLike;
  issuerQy: FieldLike;
  nullifier: FieldLike;
  identitySecret: FieldLike;
  passphrase: FieldLike;
}): Promise<Witness>;

export declare function poseidon2(fields: FieldLike[]): Promise<string>;
export declare function computeNullifier(
  identitySecret: FieldLike,
  userOpHash: FieldLike,
): Promise<string>;

export declare function computeIdentityCommitment(parameters: {
  identityValue: string;
  identityJsonLength: number;
  passphrase: FieldLike;
}): Promise<string>;
