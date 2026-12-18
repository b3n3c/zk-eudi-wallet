import { isAddress, parseEther, type Address, type Hex } from "viem";

import type { PidCredential } from "../pidCredential.js";
import type { AccountIdentity } from "../zkEudiAccount.js";
import type {
  Interaction,
  Report,
  TransferResult,
  WalletPorts,
} from "./ports.js";

/**
 * The wallet, with no React in it: locked (only a PID opens it) or open. Each
 * routine takes the current state and returns the next, so the rules can be
 * tested without a browser.
 */

export interface WalletSession {
  address: Address;
  balance: bigint;
  deployed: boolean;
  /** Enough to build and hash an operation before asking the wallet to sign. */
  identity: AccountIdentity;
}

export interface WalletState {
  session?: WalletSession;
  /**
   * The stretched passphrase, held while the wallet is open. Argon2id is
   * salted with the holder's own identifier, which is only in hand while a
   * credential is, so it cannot be re-derived at transfer time.
   */
  passphrase?: Hex;
  /** A credential from a run that was cut short, re-used silently on retry. */
  carried?: PidCredential;
}

/** The state a page starts in, with anything a killed tab left behind. */
export function restore(ports: WalletPorts): WalletState {
  const stored = ports.vault.recall();
  return {
    carried: ports.vault.held(),
    ...(stored
      ? {
          passphrase: stored.passphrase,
          session: {
            address: stored.address,
            balance: BigInt(stored.balance),
            deployed: stored.deployed,
            identity: stored.identity,
          },
        }
      : {}),
  };
}

/** Reconciles a restored session with the chain, leaving it alone if unreachable. */
export async function reconcile(
  ports: WalletPorts,
  state: WalletState,
): Promise<WalletState> {
  if (!state.session) return state;
  try {
    const now = await ports.chain.balanceOf(state.session.address);
    return { ...state, session: { ...state.session, ...now } };
  } catch {
    // Unreachable node. The session is still the holder's; leave it.
    return state;
  }
}

/**
 * Refuses a credential the issuer has revoked. A failed check is not a
 * revocation: an unreachable status list must not strand the holder.
 */
async function requireUsable(
  ports: WalletPorts,
  credential: PidCredential,
  report: Report,
): Promise<void> {
  const status = await ports.credentials.checkStatus(credential.presentation);
  report(`  ${status.detail}`);
  if (!status.usable) {
    throw new Error(
      `This credential has been revoked by its issuer.\n\n  ${status.detail}\n\n` +
        `Re-issue the PID in your wallet and open this again.`,
    );
  }
}

/**
 * Makes sure the registry has verified this credential's issuer, presenting the
 * certificate if nobody has yet. Permissionless and idempotent, so there is
 * nothing to ask the holder. Must run while the presentation is in hand: the
 * account checks again during signing, when the certificate is gone.
 */
async function ensureIssuerKnown(
  ports: WalletPorts,
  credential: PidCredential,
  report: Report,
): Promise<void> {
  const qx = credential.issuerQx as Hex;
  const qy = credential.issuerQy as Hex;
  if (await ports.chain.isIssuerKnown(qx, qy)) return;

  report("Nobody has presented this issuer's certificate yet. Doing it now...");
  try {
    const output = await ports.chain.registerIssuer(
      credential.issuerCertificate,
    );
    for (const line of output.split(/\r?\n/)) report(`  ${line}`);
  } catch (error) {
    throw new Error(
      `This credential's issuer is not on the chain's trust registry, and ` +
        `presenting its certificate did not put it there.\n\n` +
        `  issuer key: ${credential.issuerQx}\n` +
        `  ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  // Registration succeeded, but maybe against another registry; catch that here
  // rather than as an unexplained validation failure.
  if (!(await ports.chain.isIssuerKnown(qx, qy))) {
    throw new Error(
      `The certificate was accepted, but the registry this page reads still ` +
        `does not know the key.\n\n  issuer key: ${credential.issuerQx}\n\n` +
        `It was registered somewhere else: the page and whoever sent that ` +
        `transaction disagree about which deployment is current.`,
    );
  }
}

/**
 * Opens the wallet: a credential and a passphrase imply an address. A credential
 * carried from an unfinished run is re-used; a fresh one is held before anything
 * slow runs and released once the wallet is open.
 */
export async function unlock(
  ports: WalletPorts,
  state: WalletState,
  typed: string,
  interaction: Interaction,
): Promise<WalletState> {
  const { report } = interaction;

  // The vault holds what a run that died mid-flight left behind.
  let credential = state.carried ?? ports.vault.held();

  if (credential) {
    report("Re-using the credential from the run that was cut short.");
  } else {
    credential = await ports.credentials.obtain({ interaction });
    report("Credential received.");
    ports.vault.hold(credential);
  }

  await ports.credentials.captureForReplay(credential.presentation);
  await requireUsable(ports, credential, report);
  await ensureIssuerKnown(ports, credential, report);

  const derived = await ports.credentials.derive({
    credential,
    passphrase: typed,
    report,
  });

  const address = await ports.chain.addressFor(derived.identity.commitment);
  let balance = await ports.chain.balanceOf(address);

  if (!balance.deployed) {
    report("Creating your account on chain...");
    await ports.chain.createAccount({
      commitment: derived.identity.commitment,
      credential,
      report,
    });
    balance = await ports.chain.balanceOf(address);
  }

  const session: WalletSession = {
    address,
    ...balance,
    identity: derived.identity,
  };

  ports.vault.remember({
    address,
    passphrase: derived.passphrase,
    balance: balance.balance.toString(),
    deployed: balance.deployed,
    identity: derived.identity,
  });
  ports.vault.release();

  report(`Your wallet is ${address}.`);
  report("Nothing about it says who you are.");

  return { session, passphrase: derived.passphrase, carried: undefined };
}

/**
 * Sends ETH, authorised by a fresh presentation.
 *
 * The wallet is asked from inside signing, once the operation is built and
 * hashed, because the key-binding JWT has to commit to that hash.
 */
export async function send(
  ports: WalletPorts,
  state: WalletState,
  to: string,
  amount: string,
  interaction: Interaction,
): Promise<WalletState> {
  const { report } = interaction;

  if (!isAddress(to)) throw new Error(`"${to}" is not an address`);
  const value = parseEther(amount);
  if (value <= 0n) throw new Error("enter an amount above zero");
  if (!state.session || !state.passphrase) {
    throw new Error("open your wallet first");
  }

  const session = state.session;

  report(`Sending ${amount} ETH to ${to}.`);
  report("Your wallet will be asked to sign this exact transfer.");

  const result: TransferResult = await ports.payments.transfer({
    identity: session.identity,
    passphrase: state.passphrase,
    to: to as Address,
    value,
    report,
    requestCredential: async (userOpHash: Hex) => {
      const credential = await ports.credentials.obtain({
        nonce: userOpHash.slice(2),
        interaction,
      });
      await requireUsable(ports, credential, report);
      await ensureIssuerKnown(ports, credential, report);
      return credential;
    },
  });

  report(`UserOperation: ${result.userOpHash}`);
  report(`Transaction:   ${result.transactionHash}`);
  if (!result.success) throw new Error("the transaction reverted");

  report(`Sent. ${amount} ETH is now at ${to}.`);

  return applyBalance(
    ports,
    state,
    await ports.chain.balanceOf(session.address),
  );
}

/** Re-reads what is on chain, without asking the wallet again. */
export async function refresh(
  ports: WalletPorts,
  state: WalletState,
  report: Report,
): Promise<WalletState> {
  if (!state.session) return state;
  const now = await ports.chain.balanceOf(state.session.address);
  report(`Balance: ${now.balance} wei`);
  return applyBalance(ports, state, now);
}

function applyBalance(
  ports: WalletPorts,
  state: WalletState,
  balance: { balance: bigint; deployed: boolean },
): WalletState {
  if (!state.session || !state.passphrase) return state;
  const session = { ...state.session, ...balance };
  ports.vault.remember({
    address: session.address,
    passphrase: state.passphrase,
    balance: session.balance.toString(),
    deployed: session.deployed,
    identity: session.identity,
  });
  return { ...state, session };
}

/** Forgets everything this page knew about the holder. */
export function lock(ports: WalletPorts): WalletState {
  ports.vault.forget();
  ports.vault.release();
  return {};
}
