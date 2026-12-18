import {
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";

import {
  base64UrlEncode,
  sdEntryFor,
  utf8ToBytes,
} from "@zk-eudi/proof-inputs";

import { makeCertificate } from "./certificates.js";
import { normaliseLowS, raiseS } from "./p256.js";

/**
 * Builds a synthetic SD-JWT VC for tests, in the real format; only the issuer
 * is synthetic (a generated key instead of a QTSP).
 */

export interface SyntheticCredential {
  /** The `<jwt>~<disclosure>~...~` string a wallet would return in vp_token. */
  presentation: string;
  /** The issuer's leaf certificate, base64 DER: what `x5c[0]` carries. */
  certificateDer: string;
  /** The CA that signed the leaf. Its key is what the registry is seeded with. */
  caQx: string;
  caQy: string;
  caPem: string;
  /** Issuer public key, affine coordinates, 0x-prefixed 32 bytes. */
  issuerQx: string;
  issuerQy: string;
  /** PEM of the issuer certificate, for the registry entry. */
  publicKeyPem: string;
  birthdate: string;
  /** The identifier the wallet's address is derived from. */
  administrativeNumber: string;
  /** Pass to `createSyntheticCredential` to issue another under the same issuer. */
  keys: IssuerKeys;
  /**
   * The wallet key this credential is bound to, named in its `cnf` claim.
   * A presentation is only usable once `attachKeyBinding` has signed with it.
   */
  holderKey: { privateKey: KeyObject; publicKey: KeyObject };
}

/** An issuer and the CA above it, reusable across credentials. */
export interface IssuerKeys {
  issuer: { privateKey: KeyObject; publicKey: KeyObject };
  ca: { privateKey: KeyObject; publicKey: KeyObject };
}

function toHex(bytes: Uint8Array | Buffer): string {
  return "0x" + Buffer.from(bytes).toString("hex");
}

function pkcs8Of(key: KeyObject): KeyObject {
  return createPrivateKey(key.export({ format: "pem", type: "pkcs8" }));
}

function jwkOf(key: KeyObject): { x: string; y: string } {
  return key.export({ format: "jwk" }) as { x: string; y: string };
}

/**
 * `["<salt>","<name>",<value>]`, base64url-encoded, per SD-JWT.
 *
 * `spaced` reproduces what the EUDI reference issuer emits, a space after each
 * comma. The digest commits to those exact bytes, so it is not cosmetic.
 */
function makeDisclosure(name: string, value: unknown, spaced = true): string {
  const salt = base64UrlEncode(new Uint8Array(randomBytes(16)));
  const json = spaced
    ? `["${salt}", ${JSON.stringify(name)}, ${JSON.stringify(value)}]`
    : JSON.stringify([salt, name, value]);
  return base64UrlEncode(utf8ToBytes(json));
}

export async function createSyntheticCredential(
  options: {
    includeX5c?: boolean;
    birthdate?: string;
    /** Serialise disclosures the way the EUDI issuer does. Default true. */
    spacedDisclosures?: boolean;
    /** The PID's `personal_administrative_number`. Varying it gives a different person. */
    administrativeNumber?: string;
    /**
     * Extra bytes in a claim placed before `_sd`, which slides every digest
     * along by that much. The digest's offset mod 3 selects which branch of
     * the circuit's window comparison runs, so a sweep over 0, 1, 2 covers all.
     */
    payloadPadding?: number;
    /** Emit a signature in the upper half of the `s` range, as real issuers do half the time. */
    highS?: boolean;
    /** The credential's own expiry, seconds since the epoch. */
    exp?: number;
    /**
     * Issue under an existing issuer and CA rather than minting new ones. One
     * issuer serves a whole population in reality; a fresh key per holder
     * would make the issuer key a per-person identifier.
     */
    issuer?: IssuerKeys;
  } = {},
): Promise<SyntheticCredential> {
  const includeX5c = options.includeX5c ?? true;
  const spaced = options.spacedDisclosures ?? true;
  const birthdate = options.birthdate ?? "1996-04-17";
  const administrativeNumber = options.administrativeNumber ?? "HU-1996-0417-882";

  const newKeyPair = () => generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const { privateKey, publicKey } = options.issuer?.issuer ?? newKeyPair();
  const ca = options.issuer?.ca ?? newKeyPair();
  // Stands in for the key a real wallet generates in secure hardware.
  const holder = newKeyPair();

  const holderJwk = jwkOf(holder.publicKey);
  const caJwk = jwkOf(ca.publicKey);
  const jwk = jwkOf(publicKey);
  const caPkcs8 = pkcs8Of(ca.privateKey);
  const pkcs8 = pkcs8Of(privateKey);

  // Decoy disclosures, so finding the right digest in `_sd` is a real search.
  const birthDateDisclosure = makeDisclosure("birthdate", birthdate, spaced);
  const identityDisclosure = makeDisclosure(
    "personal_administrative_number",
    administrativeNumber,
    spaced,
  );
  const decoys = [
    makeDisclosure("family_name", "Kovács", spaced),
    makeDisclosure("given_name", "Bence", spaced),
    makeDisclosure("place_of_birth", { country: "HU" }, spaced),
    makeDisclosure("issuing_country", "HU", spaced),
  ];
  const disclosures = [
    ...decoys.slice(0, 2),
    birthDateDisclosure,
    ...decoys.slice(2),
    identityDisclosure,
  ];

  const digests = await Promise.all(disclosures.map(sdEntryFor));

  // Member order follows the reference issuer's. It matters: `exp` is proved
  // by windowing whole base64 groups, and a member sitting last ends inside
  // the encoding's partial tail group where no such window reaches.
  const payload = {
    ...(options.payloadPadding
      ? { pad: "x".repeat(options.payloadPadding) }
      : {}),
    _sd: digests,
    iss: "https://issuer.eudiw.dev",
    iat: 1_756_000_000,
    // A year out by default; a fixed constant would silently expire.
    exp: options.exp ?? Math.floor(Date.now() / 1000) + 365 * 24 * 3600,
    vct: "urn:eudi:pid:1",
    _sd_alg: "sha-256",
    // Last, as the reference issuer emits it. Exactly `}}}` follows the `y`
    // member, so a 3-aligned window always covers it. See `locateKeyBinding`.
    cnf: { jwk: { kty: "EC", crv: "P-256", x: holderJwk.x, y: holderJwk.y } },
  };

  const header: Record<string, unknown> = {
    typ: "dc+sd-jwt",
    alg: "ES256",
  };

  // Real EUDI credentials carry the issuer certificate chain in `x5c`, which
  // is most of the signing input's size.
  const caCertificate = makeCertificate({
    subjectPublicKey: ca.publicKey,
    subjectName: "PID Issuer CA - TEST",
    issuerName: "PID Issuer CA - TEST",
    signingKey: caPkcs8,
  });
  const leafCertificate = makeCertificate({
    subjectPublicKey: publicKey,
    subjectName: "PID Issuer - TEST",
    issuerName: "PID Issuer CA - TEST",
    signingKey: caPkcs8,
  });

  let publicKeyPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  if (includeX5c) {
    header.x5c = [leafCertificate.der];
    publicKeyPem = leafCertificate.pem;
  }

  const headerB64 = base64UrlEncode(utf8ToBytes(JSON.stringify(header)));
  const payloadB64 = base64UrlEncode(utf8ToBytes(JSON.stringify(payload)));
  const signingInput = `${headerB64}.${payloadB64}`;

  const raw = cryptoSign("sha256", utf8ToBytes(signingInput), {
    key: pkcs8,
    dsaEncoding: "ieee-p1363",
  });
  const signature = options.highS ? raiseS(normaliseLowS(raw)) : normaliseLowS(raw);

  const presentation = [
    `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`,
    ...disclosures,
    "", // trailing "~": no key-binding JWT
  ].join("~");

  return {
    presentation,
    certificateDer: leafCertificate.der,
    caQx: toHex(Buffer.from(caJwk.x, "base64url")),
    caQy: toHex(Buffer.from(caJwk.y, "base64url")),
    caPem: caCertificate.pem,
    issuerQx: toHex(Buffer.from(jwk.x, "base64url")),
    issuerQy: toHex(Buffer.from(jwk.y, "base64url")),
    publicKeyPem,
    birthdate,
    administrativeNumber,
    keys: { issuer: { privateKey, publicKey }, ca },
    holderKey: holder,
  };
}

/**
 * Signs a key-binding JWT and appends it, the way a wallet does at presentation.
 *
 * The wallet signs the verifier's nonce, here the userOperation hash, which
 * binds the holder's consent to one exact transaction. `sd_hash` covers the
 * presentation up to and including the last `~`.
 */
export function attachKeyBinding(options: {
  /** A presentation with no key-binding JWT, ending in `~`. */
  presentation: string;
  holderKey: KeyObject;
  /** 64 lower-case hex characters: the userOperation hash. */
  nonce: string;
  aud?: string;
  iat?: number;
}): string {
  const presentation = options.presentation;
  if (!presentation.endsWith("~")) {
    throw new Error("a presentation to key-bind must end with '~'");
  }
  if (!/^[0-9a-f]{64}$/.test(options.nonce)) {
    throw new Error(`nonce must be 64 lower-case hex characters, got "${options.nonce}"`);
  }

  const sdHash = base64UrlEncode(
    new Uint8Array(createHash("sha256").update(presentation, "utf8").digest()),
  );

  // Exactly the serialisations the circuit asserts and rebuilds; key order matters.
  const header = base64UrlEncode(
    utf8ToBytes(JSON.stringify({ typ: "kb+jwt", alg: "ES256" })),
  );
  const payload = base64UrlEncode(
    utf8ToBytes(
      JSON.stringify({
        iat: options.iat ?? Math.floor(Date.now() / 1000),
        nonce: options.nonce,
        aud: options.aud ?? "origin:http://localhost:3000",
        sd_hash: sdHash,
      }),
    ),
  );

  const signingInput = `${header}.${payload}`;
  const signature = normaliseLowS(
    cryptoSign("sha256", utf8ToBytes(signingInput), {
      key: pkcs8Of(options.holderKey),
      dsaEncoding: "ieee-p1363",
    }),
  );

  return `${presentation}${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;
}
