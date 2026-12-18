import type { Address, Hex } from "viem";

import type { AccountIdentity } from "./zkEudiAccount.js";

/**
 * Enough to reopen the wallet after the page is killed: the account is re-derived,
 * and the last balance covers an unreachable node. `sessionStorage`, so closing
 * the tab forgets it. Stores the stretched passphrase, not the typed one.
 */
const KEY = "zk-eudi:session";

export interface StoredSession {
  address: Address;
  /** Argon2id output, not the typed string. */
  passphrase: Hex;
  /** Decimal wei. JSON has no bigint. */
  balance: string;
  deployed: boolean;
  /** Enough to build and hash an operation without asking the wallet first. */
  identity: AccountIdentity;
}

export function rememberSession(session: StoredSession): void {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(session));
  } catch {
    // Storage disabled. The wallet still works until the page reloads.
  }
}

export function recallSession(): StoredSession | undefined {
  try {
    const stored = sessionStorage.getItem(KEY);
    if (!stored) return undefined;

    const session = JSON.parse(stored) as StoredSession;
    // A session without an identity cannot send anything, so treat it as absent.
    return session.address && session.passphrase && session.identity?.commitment
      ? session
      : undefined;
  } catch {
    return undefined;
  }
}

export function forgetSession(): void {
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    // Nothing stored, or storage disabled.
  }
}
