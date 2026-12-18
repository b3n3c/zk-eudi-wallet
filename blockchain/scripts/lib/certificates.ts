import {
  X509Certificate,
  createPrivateKey,
  generateKeyPairSync,
  sign as cryptoSign,
} from "node:crypto";

/**
 * Certificate minting for the demo trust chains, shared by the synthetic PID
 * issuer and the development relying party that signs wallet requests.
 */

const OID_COMMON_NAME = [0x55, 0x04, 0x03];
const OID_ECDSA_WITH_SHA384 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_BASIC_CONSTRAINTS = [0x55, 0x1d, 0x13];
const OID_SUBJECT_ALT_NAME = [0x55, 0x1d, 0x11];

/**
 * Mints a minimal X.509 certificate signed with ecdsa-with-SHA384, as the real
 * EUDI PID CAs are. `node:crypto` cannot issue certificates, so the DER is built by hand.
 */
export function makeCertificate(options: {
  subjectPublicKey: ReturnType<typeof generateKeyPairSync>["publicKey"];
  subjectName: string;
  issuerName: string;
  signingKey: ReturnType<typeof createPrivateKey>;
  /**
   * Emit a v3 certificate carrying `basicConstraints`. The on-chain parser
   * only reads the subject key, but a PKIX path validator will not accept an
   * issuer that does not assert `CA:TRUE`.
   */
  isCa?: boolean;
  /** Subject alternative name, for `x509_san_dns` client identification. */
  dnsName?: string;
}): { der: string; pem: string } {
  const spki = options.subjectPublicKey.export({
    format: "der",
    type: "spki",
  }) as Buffer;

  const distinguishedName = (commonName: string) =>
    der(
      0x30,
      der(
        0x31,
        der(
          0x30,
          Buffer.concat([
            der(0x06, Buffer.from(OID_COMMON_NAME)),
            der(0x0c, Buffer.from(commonName, "utf8")),
          ]),
        ),
      ),
    );

  const algorithm = der(0x30, der(0x06, Buffer.from(OID_ECDSA_WITH_SHA384)));

  const validity = der(
    0x30,
    Buffer.concat([
      der(0x17, Buffer.from("250101000000Z", "utf8")),
      der(0x17, Buffer.from("350101000000Z", "utf8")),
    ]),
  );

  const extensions: Buffer[] = [];
  if (options.isCa !== undefined) {
    extensions.push(
      extension(
        OID_BASIC_CONSTRAINTS,
        true,
        der(0x30, options.isCa ? der(0x01, Buffer.from([0xff])) : Buffer.alloc(0)),
      ),
    );
  }
  if (options.dnsName) {
    extensions.push(
      extension(
        OID_SUBJECT_ALT_NAME,
        false,
        der(0x30, der(0x82, Buffer.from(options.dnsName, "utf8"))), // [2] dNSName
      ),
    );
  }

  // v3 (version value 2) only when an extension is present; absent means v1.
  const isV3 = extensions.length > 0;
  const tbs = der(
    0x30,
    Buffer.concat([
      ...(isV3 ? [der(0xa0, der(0x02, Buffer.from([0x02])))] : []),
      der(0x02, Buffer.from([0x01])), // serialNumber
      algorithm,
      distinguishedName(options.issuerName),
      validity,
      distinguishedName(options.subjectName),
      spki,
      ...(isV3 ? [der(0xa3, der(0x30, Buffer.concat(extensions)))] : []),
    ]),
  );

  const tbsSignature = cryptoSign("sha384", tbs, { key: options.signingKey });
  const certificate = der(
    0x30,
    Buffer.concat([
      tbs,
      algorithm,
      der(0x03, Buffer.concat([Buffer.from([0x00]), tbsSignature])),
    ]),
  );

  const base64 = certificate.toString("base64");
  const pem = [
    "-----BEGIN CERTIFICATE-----",
    ...(base64.match(/.{1,64}/g) ?? []),
    "-----END CERTIFICATE-----",
    "",
  ].join("\n");

  // If node cannot parse it, neither can the deploy script.
  void new X509Certificate(pem);

  return { der: base64, pem };
}

/** One X.509 v3 extension: `SEQUENCE { OID, BOOLEAN critical, OCTET STRING }`. */
function extension(oid: number[], critical: boolean, value: Buffer): Buffer {
  return der(
    0x30,
    Buffer.concat([
      der(0x06, Buffer.from(oid)),
      ...(critical ? [der(0x01, Buffer.from([0xff]))] : []),
      der(0x04, value),
    ]),
  );
}

/** DER TLV with a minimal definite-length encoding. */
export function der(tag: number, contents: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(contents.length), contents]);
}

function derLength(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length]);

  const bytes: number[] = [];
  for (let n = length; n > 0; n >>= 8) bytes.unshift(n & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
