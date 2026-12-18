import { X509Certificate, createPublicKey, type KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

/**
 * A QTSP / PID-issuer trust anchor, reduced to what the chain needs: the raw
 * affine coordinates of a P-256 key. The PEM is kept for off-chain auditing.
 */
export interface TrustAnchor {
  /** Registry key, derived from the file name (e.g. "pidissuerca02_eu"). */
  certId: string;
  /** 0x-prefixed 32-byte big-endian affine coordinates. */
  qx: string;
  qy: string;
  /** Subject DN, for human-readable deploy logs. */
  subject: string;
  pem: string;
}

function toHex32(base64url: string): string {
  const buf = Buffer.from(base64url, "base64url");
  if (buf.length !== 32) {
    throw new Error(`expected a 32-byte coordinate, got ${buf.length} bytes`);
  }
  return "0x" + buf.toString("hex");
}

/** The public key out of an X.509 certificate PEM or a bare SubjectPublicKeyInfo. */
function readP256Key(pem: string): { key: KeyObject; subject: string } {
  if (pem.includes("BEGIN CERTIFICATE")) {
    const cert = new X509Certificate(pem);
    return { key: cert.publicKey, subject: cert.subject.replace(/\n/g, ", ") };
  }
  return { key: createPublicKey(pem), subject: "(bare public key)" };
}

/** Extracts the affine coordinates from one certificate or public key. */
export function p256CoordinatesFrom(pem: string): {
  qx: string;
  qy: string;
  subject: string;
} {
  const { key, subject } = readP256Key(pem);
  const jwk = key.export({ format: "jwk" }) as {
    kty?: string;
    crv?: string;
    x?: string;
    y?: string;
  };

  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) {
    throw new Error(
      `expected an EC P-256 key, got ${jwk.kty}/${jwk.crv}. ` +
        `The Noir circuit only verifies secp256r1 signatures.`,
    );
  }

  return { qx: toHex32(jwk.x), qy: toHex32(jwk.y), subject };
}

/** Reads every `*.pem` in `pemDir` and converts it into a TrustAnchor. */
export function loadTrustAnchors(pemDir: string): TrustAnchor[] {
  if (!fs.existsSync(pemDir)) {
    throw new Error(`Trust anchor directory not found: ${pemDir}`);
  }

  const files = fs.readdirSync(pemDir).filter((f) => f.endsWith(".pem")).sort();

  return files.map((fileName) => {
    const pem = fs.readFileSync(path.join(pemDir, fileName), "utf8");
    try {
      const { qx, qy, subject } = p256CoordinatesFrom(pem);
      return { certId: path.basename(fileName, ".pem"), qx, qy, subject, pem };
    } catch (error) {
      throw new Error(
        `${fileName}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  });
}
