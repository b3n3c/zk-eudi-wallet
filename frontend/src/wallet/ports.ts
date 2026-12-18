import type { Address, Hex } from "viem";

import type { PidCredential } from "../pidCredential.js";
import type { AccountIdentity } from "../zkEudiAccount.js";

/**
 * What the wallet needs from the world, behind four ports so tests can supply
 * them: the holder's wallet app, the chain, transfers, and storage across reloads.
 */

export type Report = (line: string) => void;

/** What an action needs from the screen while it runs: somewhere to report. */
export interface Interaction {
  report: Report;
}

export interface StatusResult {
  usable: boolean;
  detail: string;
}

export interface CredentialsPort {
  /**
   * Asks the holder's wallet for a presentation.
   *
   * `nonce` is the operation hash the key-binding JWT must commit to, as 64
   * hex characters with no `0x`. Omitted when nothing is being authorised.
   */
  obtain(params: {
    nonce?: string;
    interaction: Interaction;
  }): Promise<PidCredential>;

  /** The issuer's revocation list, as the reference verifier checks it. */
  checkStatus(presentation: string): Promise<StatusResult>;

  /** Turns a credential and a typed passphrase into an account identity. */
  derive(params: {
    credential: PidCredential;
    passphrase: string;
    report: Report;
  }): Promise<{ identity: AccountIdentity; passphrase: Hex }>;

  /** Hands the presentation to the dev server so a failure can be replayed. */
  captureForReplay(presentation: string): Promise<void>;
}

export interface ChainPort {
  /** Where an account with this commitment lives, deployed or not. */
  addressFor(commitment: Hex): Promise<Address>;

  balanceOf(address: Address): Promise<{ balance: bigint; deployed: boolean }>;

  /** Whether the registry has verified a certificate for this exact key. */
  isIssuerKnown(issuerQx: Hex, issuerQy: Hex): Promise<boolean>;

  /** Brings deployment forward instead of waiting for the first transfer. */
  createAccount(params: {
    commitment: Hex;
    credential: PidCredential;
    report: Report;
  }): Promise<void>;

  /** Presents an issuer certificate to the registry. Permissionless. */
  registerIssuer(certificate: string): Promise<string>;
}

export interface TransferResult {
  userOpHash: Hex;
  transactionHash: Hex;
  success: boolean;
}

export interface PaymentsPort {
  /**
   * Sends ETH, authorised by a presentation the wallet key-binds to the
   * operation. `requestCredential` is called from inside signing, once the
   * operation exists and can be hashed.
   */
  transfer(params: {
    identity: AccountIdentity;
    passphrase: Hex;
    requestCredential: (userOpHash: Hex) => Promise<PidCredential>;
    to: Address;
    value: bigint;
    report: Report;
  }): Promise<TransferResult>;
}

/** What survives the tab being killed. */
export interface StoredSession {
  address: Address;
  passphrase: Hex;
  balance: string;
  deployed: boolean;
  identity: AccountIdentity;
}

export interface VaultPort {
  /** A credential from a run that did not finish, so a retry is free. */
  hold(credential: PidCredential): void;
  held(): PidCredential | undefined;
  release(): void;

  remember(session: StoredSession): void;
  recall(): StoredSession | undefined;
  forget(): void;
}

export interface WalletPorts {
  credentials: CredentialsPort;
  chain: ChainPort;
  payments: PaymentsPort;
  vault: VaultPort;
}
