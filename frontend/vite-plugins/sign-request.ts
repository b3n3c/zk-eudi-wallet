import fs from "node:fs";
import path from "node:path";
import { createHash, createPrivateKey, generateKeyPairSync } from "node:crypto";
import { fileURLToPath, URL } from "node:url";
import { SignJWT, importPKCS8 } from "jose";
import type { Plugin } from "vite";

import { makeCertificate } from "../../blockchain/scripts/lib/certificates.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const KEY_PATH = path.join(ROOT, ".dev-rp-key.json");
/** Where the CA certificate is written for the wallet to be told about. */
const CA_PEM_PATH = path.join(ROOT, ".dev-rp-ca.pem");

const CA_NAME = "ZK-EUDI Development Relying Party CA";

/**
 * Dev-only endpoint that signs an OpenID4VP Authorization Request. The EUDI
 * wallet requires signed requests over the DC API, and a key shipped to the page
 * would authenticate nobody. The signer never sees the response.
 */
export function signRequestPlugin(): Plugin {
  return {
    name: "zk-eudi-sign-request",
    apply: "serve",

    configureServer(server) {
      server.middlewares.use("/__dev/sign-request", (request, response) => {
        if (request.method !== "POST") {
          response.statusCode = 405;
          response.end("POST only");
          return;
        }

        let body = "";
        request.on("data", (chunk) => (body += chunk));
        request.on("end", async () => {
          response.setHeader("Content-Type", "application/json");
          try {
            const parsed = JSON.parse(body);
            const signed = await signRequestObject(parsed);
            response.statusCode = 200;
            response.end(JSON.stringify(signed));
          } catch (error) {
            response.statusCode = 500;
            response.end(
              JSON.stringify({
                error: error instanceof Error ? error.message : String(error),
              }),
            );
          }
        });
      });
    },
  };
}

interface RelyingPartyKey {
  privateKeyPem: string;
  /** The relying party's own certificate, base64 DER. */
  certificateDer: string;
  /** The CA above it, base64 DER. Sent in `x5c` and trusted by the wallet. */
  caCertificateDer: string;
}

/**
 * The development relying party's key, certificate and CA, minted once and
 * cached because the leaf's hash is the `client_id`. The wallet only trusts an
 * `x5c` chain ending at an anchor, so add `.dev-rp-ca.pem` to the wallet's build.
 */
function relyingPartyKey(): RelyingPartyKey {
  if (fs.existsSync(KEY_PATH)) {
    return JSON.parse(fs.readFileSync(KEY_PATH, "utf8"));
  }

  const authority = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const authorityKey = createPrivateKey(
    authority.privateKey.export({ format: "pem", type: "pkcs8" }),
  );
  const caCertificate = makeCertificate({
    subjectPublicKey: authority.publicKey,
    subjectName: CA_NAME,
    issuerName: CA_NAME,
    signingKey: authorityKey,
    isCa: true,
  });

  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const privateKeyPem = privateKey
    .export({ format: "pem", type: "pkcs8" })
    .toString();

  const certificate = makeCertificate({
    subjectPublicKey: publicKey,
    subjectName: "ZK-EUDI Wallet (development)",
    issuerName: CA_NAME,
    signingKey: authorityKey,
    isCa: false,
    dnsName: "localhost",
  });

  const key: RelyingPartyKey = {
    privateKeyPem,
    certificateDer: certificate.der,
    caCertificateDer: caCertificate.der,
  };
  fs.writeFileSync(KEY_PATH, JSON.stringify(key, null, 2));
  fs.writeFileSync(CA_PEM_PATH, caCertificate.pem);

  console.log(
    [
      "",
      `  Minted a development relying-party CA: ${CA_PEM_PATH}`,
      `  The wallet refuses requests ("Untrusted x5c") until it trusts this CA.`,
      `  See the README: "Making the wallet trust the development relying party".`,
      "",
    ].join("\n"),
  );

  return key;
}

export interface SignRequestBody {
  nonce: string;
  /** The origin the wallet must see the request coming from. */
  origin: string;
  dcqlQuery: unknown;
  /** Ephemeral public key the wallet encrypts its response to. */
  encryptionJwk: Record<string, unknown>;
}

/**
 * Builds the Authorization Request object, per OpenID4VP 1.0 over the DC API.
 *
 * `client_id` is `x509_hash:<base64url(SHA-256(DER))>`, the scheme that works
 * from `localhost` where `x509_san_dns` has no domain to match.
 * `expected_origins` stops the signed request being replayed on another site.
 */
export async function signRequestObject(body: SignRequestBody) {
  const { privateKeyPem, certificateDer, caCertificateDer } = relyingPartyKey();
  const key = await importPKCS8(privateKeyPem, "ES256");

  const der = Buffer.from(certificateDer, "base64");
  const clientId = `x509_hash:${createHash("sha256")
    .update(der)
    .digest("base64url")}`;

  const request = await new SignJWT({
    client_id: clientId,
    response_type: "vp_token",
    // Wallet Core defaults to EncryptionPolicy.HAIP, which accepts nothing else.
    response_mode: "dc_api.jwt",
    nonce: body.nonce,
    dcql_query: body.dcqlQuery,
    expected_origins: [body.origin],
    client_metadata: {
      jwks: { keys: [body.encryptionJwk] },
      encrypted_response_enc_values_supported: ["A128GCM"],
      vp_formats_supported: {
        "dc+sd-jwt": {
          "sd-jwt_alg_values": ["ES256"],
          "kb-jwt_alg_values": ["ES256"],
        },
      },
    },
  })
    .setProtectedHeader({
      alg: "ES256",
      typ: "oauth-authz-req+jwt",
      // Leaf first, then the CA, so a failure is about trust rather than a missing link.
      x5c: [certificateDer, caCertificateDer],
    })
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(key);

  return { request, clientId };
}
