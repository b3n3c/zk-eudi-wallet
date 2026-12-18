import {
  base64UrlDecode,
  bytesToHex,
  locateIdentity,
  sha256,
  toHex32,
  utf8ToBytes,
  type LocatedIdentity,
} from "@zk-eudi/proof-inputs";
import type { Hex } from "viem";

/**
 * The DCQL query sent to the wallet, and the parsing of its SD-JWT VC
 * presentation into everything the prover needs.
 */

export interface PidCredential {
  /** The raw SD-JWT VC presentation, exactly as the wallet returned it. */
  presentation: string;
  /** Issuer P-256 key recovered from the credential's x5c header. */
  issuerQx: Hex;
  issuerQy: Hex;
  /** The leaf certificate itself, base64 DER, for registering the issuer. */
  issuerCertificate: string;
  /** Stable, private per-holder value. Never leaves this tab. */
  identitySecret: Hex;
}

export interface PidCredentialOptions {
  /** Overrides the default identity-secret derivation. */
  deriveIdentitySecret?: (located: LocatedIdentity) => Promise<Hex>;
}

export const QUERY_ID = "pid_credential";

/**
 * The one claim this wallet asks for: the EUDI PID rulebook makes it unique
 * per person, and it never leaves this tab.
 */
const IDENTITY_CLAIM = "personal_administrative_number";

/**
 * A DCQL query for exactly one attribute, which is what makes this a genuine
 * selective disclosure: every other disclosure is simply not sent.
 */
export function pidQuery(vct: string, purpose: string) {
  return {
    credentials: [
      {
        id: QUERY_ID,
        format: "dc+sd-jwt",
        meta: { vct_values: [vct] },
        claims: [{ path: [IDENTITY_CLAIM] }],
      },
    ],
    credential_sets: [{ options: [[QUERY_ID]], purpose, required: true }],
  };
}

// DER prefix of a SubjectPublicKeyInfo for id-ecPublicKey over prime256v1,
// through to the start of the uncompressed point. Every P-256 certificate has
// exactly these bytes, which lifts the key out without an X.509 parser.
const P256_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x13, // SEQUENCE (AlgorithmIdentifier)
  0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // prime256v1
  0x03, 0x42, 0x00, // BIT STRING (66 bytes), 0 unused bits
  0x04, // uncompressed point
]);

function indexOfBytes(haystack: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

/**
 * Recovers the issuer's P-256 coordinates from the `x5c` header. Only used to
 * work out which registry entry the credential belongs to; the key the proof
 * is checked against is the one the smart account cached from the registry.
 */
export function issuerKeyFromX5c(certificateBase64: string): {
  qx: Hex;
  qy: Hex;
} {
  const der = base64UrlDecode(
    certificateBase64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
  );

  const at = indexOfBytes(der, P256_SPKI_PREFIX);
  if (at < 0) {
    throw new Error("issuer certificate does not carry an uncompressed P-256 key");
  }

  const point = at + P256_SPKI_PREFIX.length;
  return {
    qx: bytesToHex(der.subarray(point, point + 32)) as Hex,
    qy: bytesToHex(der.subarray(point + 32, point + 64)) as Hex,
  };
}

/**
 * Default identity secret: a domain-separated hash of the disclosure's salt.
 * This is the nullifier's pre-image, not the account's. Pass
 * `deriveIdentitySecret` to bind it to something the browser holds alone.
 */
async function defaultIdentitySecret(located: LocatedIdentity): Promise<Hex> {
  const digest = await sha256(
    utf8ToBytes(`zk-eudi-wallet:identity:v1:${located.saltB64}`),
  );
  // Mask to 248 bits so the value is always a valid BN254 field element.
  return toHex32(BigInt(bytesToHex(digest)) >> 8n) as Hex;
}

/** Turns a wallet presentation into everything the prover needs. */
export async function toPidCredential(
  presentation: string,
  options: PidCredentialOptions = {},
): Promise<PidCredential> {
  const located = await locateIdentity({ presentation });

  const x5c = located.header.x5c;
  if (!Array.isArray(x5c) || x5c.length === 0) {
    throw new Error(
      "credential header has no x5c; supply the issuer key from the registry instead",
    );
  }

  const certificate = x5c[0] as string;
  const { qx, qy } = issuerKeyFromX5c(certificate);
  const derive = options.deriveIdentitySecret ?? defaultIdentitySecret;

  return {
    presentation,
    issuerQx: qx,
    issuerQy: qy,
    issuerCertificate: certificate,
    identitySecret: await derive(located),
  };
}
