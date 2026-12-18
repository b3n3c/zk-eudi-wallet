import type { Address, Hex } from "viem";
import { entryPoint08Address } from "viem/account-abstraction";
import {
  computeIdentityCommitment,
  locateIdentity,
  passphraseToField,
} from "@zk-eudi/proof-inputs";

import { beginCapture, endCapture } from "./capture.js";
import type { AppConfig } from "./config.js";
import type { AccountIdentity } from "./zkEudiAccount.js";
import { isDcApiAvailable, requestPidCredentialViaDcApi } from "./dcApi.js";
import type { PidCredential } from "./pidCredential.js";
import type { Report } from "./wallet/ports.js";
import { timed } from "./timing.js";

/**
 * The wallet's side effects: asking the holder's wallet, deriving an address,
 * and transferring. Ordering and re-use rules live in `wallet/wallet.ts`.
 */

/**
 * Asks the holder's wallet for a presentation over the Digital Credentials API,
 * the only route; without it, or outside a secure context, the holder is told so.
 */
export async function obtainCredential(
  config: AppConfig,
  report: Report,
  /**
   * The nonce the wallet must key-bind to: this operation's hash, as 64 hex
   * characters with no `0x`. Omitted when nothing is being authorised.
   */
  nonce?: string,
): Promise<PidCredential> {
  if (!isDcApiAvailable()) {
    throw new Error(
      "This browser cannot reach your wallet. It needs the W3C Digital " +
        "Credentials API (Chrome 141 or later) and a secure context: https, " +
        "or http://localhost. On an Android device or emulator, `adb reverse` " +
        "is what makes the page localhost.",
    );
  }

  report("Asking your wallet for the credential (Digital Credentials API)...");
  const credential = await requestPidCredentialViaDcApi({
    vct: config.vct,
    nonce,
  });
  report("Wallet answered.");
  return credential;
}

/**
 * Derives the account identity from a credential and a typed passphrase. Also
 * returns the stretched passphrase, since Argon2id is salted with the holder's
 * identifier, which is only in hand with a credential.
 */
export async function deriveIdentity(
  credential: PidCredential,
  passphrase: string,
  report: Report = () => {},
): Promise<{ identity: AccountIdentity; passphrase: Hex }> {
  const located = await locateIdentity({
    presentation: credential.presentation,
  });

  report("  stretching the passphrase (Argon2id, 19 MiB)...");
  const stretched = (await timed("argon2id", () =>
    passphraseToField(passphrase, located.identityValue),
  )) as Hex;

  const commitment = (await computeIdentityCommitment({
    identityValue: located.identityValue,
    identityJsonLength: located.identityJsonLength,
    passphrase: stretched,
  })) as Hex;

  return {
    identity: {
      commitment,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
    },
    passphrase: stretched,
  };
}

/**
 * Deploys the account ahead of its first transfer, at the address initCode would
 * use. The dev server pays, so this is development only.
 */
export async function createAccount(
  commitment: Hex,
  credential: PidCredential,
  report: Report,
): Promise<void> {
  if (!import.meta.env.DEV) {
    report("  It will be created by your first transfer.");
    return;
  }

  try {
    const response = await fetch("/__dev/deploy-account", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        commitment,
        issuerQx: credential.issuerQx,
        issuerQy: credential.issuerQy,
      }),
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error ?? response.statusText);
    for (const line of String(body.output).split(/\r?\n/)) {
      report(`  ${line}`);
    }
  } catch (error) {
    // Not fatal: the first UserOperation will deploy it from initCode.
    report(
      `  Could not create it now (${
        error instanceof Error ? error.message : String(error)
      }).`,
    );
    report("  Your first transfer will deploy it instead.");
  }
}

/**
 * Sends ETH, authorised by a fresh presentation of the holder's PID.
 *
 * The wallet is asked from inside signing, once the operation is built and
 * hashed, because the key-binding JWT has to commit to that hash.
 */
export async function transfer(params: {
  config: AppConfig;
  identity: AccountIdentity;
  /** Already stretched, since the identifier that salts the KDF is not in hand. */
  passphrase: Hex;
  requestCredential: (userOpHash: Hex) => Promise<PidCredential>;
  to: Address;
  value: bigint;
  report: Report;
}) {
  // Imported lazily: this is the only thing that needs barretenberg, the Noir
  // runtime and the compiled circuit, about 8 MB of module graph.
  const { sendPidUserOp } = await import("./sendPidUserOp.js");

  const { config } = params;
  const summary = {
    chainId: config.chain.id,
    entryPoint: entryPoint08Address,
    accountFactory: config.accountFactory,
    trustRegistry: config.trustRegistry,
    paymaster: config.paymaster,
    to: params.to,
    value: params.value,
  };

  beginCapture();
  try {
    const result = await sendPidUserOp({
      identity: params.identity,
      requestCredential: params.requestCredential,
      config,
      passphrase: params.passphrase,
      call: { to: params.to, value: params.value },
      onProgress: params.report,
    });
    await endCapture({
      outcome: result.success ? "ok" : "reverted",
      ...summary,
      ...result,
    });
    return result;
  } catch (error) {
    await endCapture({
      outcome: "failed",
      error: error instanceof Error ? error.message : String(error),
      ...summary,
    });
    throw error;
  }
}

/**
 * Hands the raw presentation to the dev server so a failure can be reproduced
 * in Node. Development only, and best-effort.
 */
export async function captureForReplay(presentation: string) {
  if (!import.meta.env.DEV) return;
  try {
    await fetch("/__dev/capture", { method: "POST", body: presentation });
  } catch {
    // No dev endpoint. Not worth interrupting the run over.
  }
}

/**
 * Presents an issuer certificate to the registry through the dev server, which
 * holds a key to pay for the transaction. A build needs the issuer already registered.
 */
export async function registerIssuer(certificate: string): Promise<string> {
  if (!import.meta.env.DEV) {
    throw new Error(
      "presenting it costs gas, and a page with no key of its own cannot pay " +
        "for it. Register the issuer with scripts/register-issuer.ts.",
    );
  }

  const response = await fetch("/__dev/register-issuer", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ certificate }),
  });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error ?? response.statusText);
  return body.output as string;
}
