import {
  CompactEncrypt,
  compactDecrypt,
  compactVerify,
  exportJWK,
  generateKeyPair,
  importJWK,
  importX509,
} from "jose";
import { bytesToHex } from "@zk-eudi/proof-inputs";

import { capture } from "./capture.js";
import { pidQuery, toPidCredential, QUERY_ID } from "./pidCredential.js";
import type { PidCredential, PidCredentialOptions } from "./pidCredential.js";

/**
 * Requests the credential through the W3C Digital Credentials API, so the
 * browser brokers it to the wallet app with no network in between.
 *
 * The EUDI wallet accepts only `openid4vp-v1-signed`, so the request must be
 * signed by a key that cannot live here (see `vite-plugins/sign-request.ts`),
 * and by default it encrypts the response as a JWE under `dc_api.jwt`.
 */

/** OpenID4VP 1.0's protocol identifier for a signed request over the DC API. */
const PROTOCOL = "openid4vp-v1-signed";

/** Minimal shape of the DC API; TypeScript's DOM library does not describe it yet. */
interface DigitalCredentialRequest {
  protocol: string;
  data: unknown;
}

interface DigitalCredential {
  protocol: string;
  data: { response?: string; vp_token?: Record<string, string[]> };
}

function digitalCredentials(): {
  get(options: {
    digital: { requests: DigitalCredentialRequest[] };
    signal?: AbortSignal;
  }): Promise<DigitalCredential>;
} | undefined {
  const credentials = navigator.credentials as unknown as
    | { get?: unknown }
    | undefined;
  if (!credentials || typeof credentials.get !== "function") return undefined;
  return credentials as never;
}

/**
 * Whether this browser can hand the request to a wallet directly. Feature
 * detection; a secure context is required, which `http://localhost` satisfies.
 */
export function isDcApiAvailable(): boolean {
  return (
    window.isSecureContext &&
    typeof (globalThis as Record<string, unknown>).DigitalCredential !==
      "undefined" &&
    digitalCredentials() !== undefined
  );
}

export interface DcApiConfig extends PidCredentialOptions {
  /** vct of the credential to ask for. */
  vct?: string;
  /** Shown to the user in the wallet's consent screen. */
  purpose?: string;
  /**
   * The nonce the wallet must sign into its key-binding JWT: the userOperation
   * hash, which turns the wallet's signature into consent to one transaction.
   * Left unset only where nothing is being authorised.
   */
  nonce?: string;
  /**
   * A pre-signed Authorization Request object. A pool of these can be minted
   * offline; when absent the dev server signs one on demand.
   */
  requestJwt?: string;
}

/**
 * Asks the wallet for an identity presentation, without a server in the path.
 *
 * @throws if the browser has no DC API, if the user dismisses the picker, or
 *         if no wallet holds a matching credential.
 */
export async function requestPidCredentialViaDcApi(
  config: DcApiConfig,
): Promise<PidCredential> {
  const api = digitalCredentials();
  if (!api) {
    throw new Error("this browser has no Digital Credentials API");
  }

  // The response is encrypted to this key, which exists only in this tab and
  // only for this request.
  const { publicKey, privateKey } = await generateKeyPair("ECDH-ES", {
    crv: "P-256",
    extractable: true,
  });
  const encryptionJwk = {
    ...(await exportJWK(publicKey)),
    use: "enc",
    alg: "ECDH-ES",
    kid: crypto.randomUUID(),
  };

  // The userOperation hash when one is being authorised.
  const nonce =
    config.nonce ?? bytesToHex(crypto.getRandomValues(new Uint8Array(32))).slice(2);
  const dcqlQuery = pidQuery(
    config.vct ?? "urn:eudi:pid:1",
    config.purpose ?? "Prove you hold this identity",
  );

  const request =
    config.requestJwt ??
    (await signRequest({ nonce, dcqlQuery, encryptionJwk }));

  const ask: DigitalCredentialRequest = {
    protocol: PROTOCOL,
    data: { request },
  };
  capture("02-wallet-request.json", {
    protocol: PROTOCOL,
    nonce,
    dcqlQuery,
    encryptionJwk,
    request,
  });

  const credential = await api.get({ digital: { requests: [ask] } });
  capture("03-wallet-response.json", credential.data);

  const presentation = await presentationFrom(credential, privateKey);
  capture("05-presentation.txt", presentation);

  return toPidCredential(presentation, config);
}

/** Asks the dev server for a signed request object. */
async function signRequest(body: {
  nonce: string;
  dcqlQuery: unknown;
  encryptionJwk: unknown;
}): Promise<string> {
  const url = "/__dev/sign-request";
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...body, origin: location.origin }),
  });

  const payload = await response.json();
  if (!response.ok) {
    throw new Error(
      `could not obtain a signed request from ${url}: ` +
        `${payload.error ?? response.statusText}. A signed request object is ` +
        `required because the EUDI wallet enables only "${PROTOCOL}" over the ` +
        `DC API; supply one with requestJwt if you have pre-signed a pool.`,
    );
  }
  return payload.request;
}

/**
 * Pulls the SD-JWT presentation out of the wallet's response. `dc_api.jwt`
 * wraps the whole `vp_token` in a JWE; the plaintext is an ordinary OpenID4VP
 * authorization response.
 */
async function presentationFrom(
  credential: DigitalCredential,
  privateKey: CryptoKey,
): Promise<string> {
  let vpToken = credential.data?.vp_token;

  if (credential.data?.response) {
    const { plaintext } = await compactDecrypt(
      credential.data.response,
      privateKey,
    );
    const decrypted = JSON.parse(new TextDecoder().decode(plaintext));
    capture("04-wallet-response-decrypted.json", decrypted);
    vpToken = decrypted.vp_token;
  }

  const matches = vpToken?.[QUERY_ID];
  if (!Array.isArray(matches) || typeof matches[0] !== "string") {
    throw new Error(
      `the wallet returned no presentation for "${QUERY_ID}". It answered the ` +
        `request but matched no credential, which usually means the PID is ` +
        `held in mdoc rather than SD-JWT form.`,
    );
  }
  return matches[0];
}

if (import.meta.env.DEV) {
  // Exposes enough of jose for a stand-in wallet to verify a request and
  // encrypt a response the way a real one would.
  (globalThis as Record<string, unknown>).__dcApiCrypto = {
    CompactEncrypt,
    compactVerify,
    importJWK,
    importX509,
  };
}
