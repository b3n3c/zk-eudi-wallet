import { X509Certificate } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { p256CoordinatesFrom } from "./trustAnchors.js";

/**
 * Works out which certification authority signed a leaf certificate.
 *
 * A hint, not a check: `TrustAnchorRegistry.registerIssuer` verifies the CA's
 * signature on-chain and reverts if it fails. This only saves the caller from
 * guessing which trust list entry to name.
 */
export interface ChainResult {
  /** Registry id of the CA whose signature verified, if any. */
  caCertId?: string;
  caSubject?: string;
  leafSubject: string;
  leafIssuer: string;
  signatureAlgorithm: string;
  notBefore: string;
  notAfter: string;
  verified: boolean;
}

const SIGNATURE_ALGORITHMS: Record<string, string> = {
  "2a8648ce3d040301": "ecdsa-with-SHA224",
  "2a8648ce3d040302": "ecdsa-with-SHA256",
  "2a8648ce3d040303": "ecdsa-with-SHA384",
  "2a8648ce3d040304": "ecdsa-with-SHA512",
  "2a864886f70d01010b": "sha256WithRSAEncryption",
  "2a864886f70d01010c": "sha384WithRSAEncryption",
};

function signatureAlgorithmOf(certificate: X509Certificate): string {
  const hex = Buffer.from(certificate.raw).toString("hex");
  for (const [oid, name] of Object.entries(SIGNATURE_ALGORITHMS)) {
    if (hex.includes(oid)) return name;
  }
  return "unknown";
}

const singleLine = (name: string) => name.replace(/\n/g, ", ");

/** Tries every CA in `pemDir` until one verifies the leaf's signature. */
export function findSigningAuthority(
  leafPem: string,
  pemDir: string,
): ChainResult {
  const leaf = new X509Certificate(leafPem);

  const result: ChainResult = {
    leafSubject: singleLine(leaf.subject),
    leafIssuer: singleLine(leaf.issuer),
    signatureAlgorithm: signatureAlgorithmOf(leaf),
    notBefore: leaf.validFrom,
    notAfter: leaf.validTo,
    verified: false,
  };

  if (!fs.existsSync(pemDir)) return result;

  for (const file of fs.readdirSync(pemDir).filter((f) => f.endsWith(".pem"))) {
    const caPem = fs.readFileSync(path.join(pemDir, file), "utf8");
    let ca: X509Certificate;
    try {
      ca = new X509Certificate(caPem);
    } catch {
      continue;
    }

    let signedByThisCa = false;
    try {
      signedByThisCa = leaf.verify(ca.publicKey);
    } catch {
      signedByThisCa = false;
    }

    if (signedByThisCa) {
      result.verified = true;
      result.caCertId = path.basename(file, ".pem");
      result.caSubject = singleLine(ca.subject);
      break;
    }
  }

  return result;
}

export function toPem(base64Der: string): string {
  const body = base64Der.replace(/\s+/g, "").match(/.{1,64}/g) ?? [];
  return [
    "-----BEGIN CERTIFICATE-----",
    ...body,
    "-----END CERTIFICATE-----",
    "",
  ].join("\n");
}

/** The issuer's P-256 key, out of a credential's `x5c[0]` certificate. */
export function issuerKeyFromX5c(base64Der: string): { qx: string; qy: string } {
  const { qx, qy } = p256CoordinatesFrom(toPem(base64Der));
  return { qx, qy };
}
