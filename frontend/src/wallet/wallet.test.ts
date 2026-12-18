import { describe, expect, it } from "vitest";
import type { Address, Hex } from "viem";

import type { PidCredential } from "../pidCredential.js";
import type {
  Interaction,
  StoredSession,
  WalletPorts,
} from "./ports.js";
import {
  lock,
  reconcile,
  refresh,
  restore,
  send,
  unlock,
  type WalletState,
} from "./wallet.js";

/**
 * The wallet's rules, exercised with no browser, node or phone: the order of
 * steps, re-use after a failed run, unregistered issuers, and the messages the
 * holder sees for unacceptable credentials.
 */

const ADDRESS = "0x1111111111111111111111111111111111111111" as Address;
const RECIPIENT = "0x2222222222222222222222222222222222222222" as Address;
const COMMITMENT = `0x${"ab".repeat(32)}` as Hex;

function credentialFor(certificate = "MIIB-leaf"): PidCredential {
  return {
    presentation: "eyJ.header~disclosure~kb",
    issuerQx: `0x${"11".repeat(32)}` as Hex,
    issuerQy: `0x${"22".repeat(32)}` as Hex,
    issuerCertificate: certificate,
    identitySecret: `0x${"33".repeat(32)}` as Hex,
  };
}

interface Recorder {
  ports: WalletPorts;
  lines: string[];
  calls: string[];
  vault: { held?: PidCredential; stored?: StoredSession };
  interaction: Interaction;
}

/** In-memory adapters for every port. */
function harness(
  overrides: {
    usable?: boolean;
    issuerKnown?: boolean;
    /** Registering throws, the way an issuer no CA in `pem/` signed would. */
    registerFails?: boolean;
    /** Registering reports success without the registry ever agreeing. */
    registerSticks?: boolean;
    deployed?: boolean;
    obtain?: () => Promise<PidCredential>;
    transfer?: WalletPorts["payments"]["transfer"];
    held?: PidCredential;
  } = {},
): Recorder {
  const lines: string[] = [];
  const calls: string[] = [];
  // Mutable, because registering an issuer is what changes the answer.
  let issuerKnown = overrides.issuerKnown ?? true;
  const vault: { held?: PidCredential; stored?: StoredSession } = {
    held: overrides.held,
  };

  const ports: WalletPorts = {
    credentials: {
      obtain: async ({ nonce }) => {
        calls.push(`obtain:${nonce ?? "none"}`);
        return overrides.obtain ? overrides.obtain() : credentialFor();
      },
      checkStatus: async () => {
        calls.push("checkStatus");
        return overrides.usable === false
          ? { usable: false, detail: "revoked on 2026-01-01" }
          : { usable: true, detail: "not revoked" };
      },
      derive: async () => {
        calls.push("derive");
        return {
          identity: {
            commitment: COMMITMENT,
            issuerQx: credentialFor().issuerQx,
            issuerQy: credentialFor().issuerQy,
          },
          passphrase: `0x${"44".repeat(32)}` as Hex,
        };
      },
      captureForReplay: async () => {
        calls.push("capture");
      },
    },

    chain: {
      addressFor: async () => ADDRESS,
      balanceOf: async () => ({
        balance: 5n,
        deployed: overrides.deployed ?? true,
      }),
      isIssuerKnown: async () => issuerKnown,
      createAccount: async () => {
        calls.push("createAccount");
      },
      registerIssuer: async () => {
        calls.push("registerIssuer");
        if (overrides.registerFails) throw new Error("no CA in pem/ signed it");
        if (overrides.registerSticks !== false) issuerKnown = true;
        return "Verified on-chain and registered.";
      },
    },

    payments: {
      transfer:
        overrides.transfer ??
        (async ({ requestCredential }) => {
          calls.push("transfer");
          // viem asks for the credential from inside signing, once the
          // operation exists and can be hashed.
          await requestCredential(`0x${"7f".repeat(32)}` as Hex);
          return {
            userOpHash: `0x${"aa".repeat(32)}` as Hex,
            transactionHash: `0x${"bb".repeat(32)}` as Hex,
            success: true,
          };
        }),
    },

    vault: {
      hold: (c) => {
        calls.push("hold");
        vault.held = c;
      },
      held: () => vault.held,
      release: () => {
        calls.push("release");
        vault.held = undefined;
      },
      remember: (s) => {
        vault.stored = s;
      },
      recall: () => vault.stored,
      forget: () => {
        vault.stored = undefined;
      },
    },
  };

  return {
    ports,
    lines,
    calls,
    vault,
    interaction: {
      report: (line) => lines.push(line),
    },
  };
}

const openState = (): WalletState => ({
  session: {
    address: ADDRESS,
    balance: 5n,
    deployed: true,
    identity: {
      commitment: COMMITMENT,
      issuerQx: credentialFor().issuerQx,
      issuerQy: credentialFor().issuerQy,
    },
  },
  passphrase: `0x${"44".repeat(32)}` as Hex,
});

describe("opening the wallet", () => {
  it("derives an address from a credential and a passphrase", async () => {
    const h = harness();
    const next = await unlock(h.ports, {}, "hunter2", h.interaction);

    expect(next.session?.address).to.equal(ADDRESS);
    expect(next.session?.identity.commitment).to.equal(COMMITMENT);
    expect(next.passphrase).to.match(/^0x4444/);
    expect(h.vault.stored?.address).to.equal(ADDRESS);
  });

  it("holds the credential before anything slow, and releases it after", async () => {
    const h = harness();
    await unlock(h.ports, {}, "hunter2", h.interaction);

    // Held before the derivation, so a page that dies mid-run keeps it.
    expect(h.calls.indexOf("hold")).to.be.lessThan(h.calls.indexOf("derive"));
    expect(h.calls).to.include("release");
    expect(h.vault.held).to.equal(undefined);
  });

  it("re-uses a carried credential instead of asking the wallet again", async () => {
    const h = harness();
    const carried = credentialFor();

    await unlock(h.ports, { carried }, "hunter2", h.interaction);

    expect(h.calls).to.not.include("obtain:none");
    expect(h.lines[0]).to.contain("Re-using the credential");
  });

  it("re-uses a held credential after a run that threw", async () => {
    const failing = harness({ issuerKnown: false, registerFails: true });
    await expect(
      unlock(failing.ports, {}, "hunter2", failing.interaction),
    ).rejects.toThrow(/did not put it there/);

    // The run died after holding it, and the caller's state never got it.
    expect(failing.vault.held).to.not.equal(undefined);

    const retry = harness({ held: failing.vault.held });
    await unlock(retry.ports, {}, "hunter2", retry.interaction);

    expect(retry.calls).to.not.include("obtain:none");
  });

  it("refuses a credential the issuer has revoked", async () => {
    const h = harness({ usable: false });
    await expect(
      unlock(h.ports, {}, "hunter2", h.interaction),
    ).rejects.toThrow(/revoked by its issuer/);
  });

  it("registers an unknown issuer rather than asking the holder to", async () => {
    const h = harness({ issuerKnown: false });
    const next = await unlock(h.ports, {}, "hunter2", h.interaction);

    // Presenting the certificate is permissionless and the contract does the
    // verifying, so there is nothing here to put to the holder. One run.
    expect(h.calls).to.include("registerIssuer");
    expect(next.session?.address).to.equal(ADDRESS);
  });

  it("leaves an issuer the registry already knows alone", async () => {
    const h = harness();
    await unlock(h.ports, {}, "hunter2", h.interaction);
    expect(h.calls).to.not.include("registerIssuer");
  });

  it("says why when the certificate cannot be registered", async () => {
    const h = harness({ issuerKnown: false, registerFails: true });
    await expect(
      unlock(h.ports, {}, "hunter2", h.interaction),
    ).rejects.toThrow(/no CA in pem\/ signed it/);
  });

  it("refuses to carry on if the registration did not land here", async () => {
    // Registered against some other deployment: otherwise this surfaces much
    // later, as a proof that fails validation with nothing to explain why.
    const h = harness({ issuerKnown: false, registerSticks: false });
    await expect(
      unlock(h.ports, {}, "hunter2", h.interaction),
    ).rejects.toThrow(/registry this page reads/);
  });

  it("creates the account when it is not deployed yet", async () => {
    const h = harness({ deployed: false });
    await unlock(h.ports, {}, "hunter2", h.interaction);
    expect(h.calls).to.include("createAccount");
  });
});

describe("sending", () => {
  it("asks the wallet to key-bind to the operation hash", async () => {
    const h = harness();
    await send(h.ports, openState(), RECIPIENT, "1.5", h.interaction);

    // No 0x, and the nonce is the hash of the operation being authorised.
    expect(h.calls).to.include(`obtain:${"7f".repeat(32)}`);
    expect(h.calls.indexOf("transfer")).to.be.lessThan(
      h.calls.indexOf(`obtain:${"7f".repeat(32)}`),
    );
  });

  it("refuses an address that is not one", async () => {
    const h = harness();
    await expect(
      send(h.ports, openState(), "not-an-address", "1", h.interaction),
    ).rejects.toThrow(/is not an address/);
  });

  it("refuses an amount at or below zero", async () => {
    const h = harness();
    await expect(
      send(h.ports, openState(), RECIPIENT, "0", h.interaction),
    ).rejects.toThrow(/above zero/);
  });

  it("refuses to send from a wallet that is not open", async () => {
    const h = harness();
    await expect(
      send(h.ports, {}, RECIPIENT, "1", h.interaction),
    ).rejects.toThrow(/open your wallet first/);
  });

  it("treats a reverted transaction as a failure", async () => {
    const h = harness({
      transfer: async () => ({
        userOpHash: `0x${"aa".repeat(32)}` as Hex,
        transactionHash: `0x${"bb".repeat(32)}` as Hex,
        success: false,
      }),
    });
    await expect(
      send(h.ports, openState(), RECIPIENT, "1", h.interaction),
    ).rejects.toThrow(/reverted/);
  });

  it("registers an unknown issuer mid-transfer too", async () => {
    const h = harness({ issuerKnown: false });
    await send(h.ports, openState(), RECIPIENT, "1", h.interaction);

    // The account checks this too, but by then the certificate is gone and
    // there is nothing left to present, so it has to happen here.
    expect(h.calls).to.include("registerIssuer");
  });

  it("refuses a revoked credential offered mid-transfer", async () => {
    const h = harness({ usable: false });
    await expect(
      send(h.ports, openState(), RECIPIENT, "1", h.interaction),
    ).rejects.toThrow(/revoked by its issuer/);
  });
});

describe("the rest of the state machine", () => {
  it("leaves a locked wallet alone when refreshing", async () => {
    const h = harness();
    expect(await refresh(h.ports, {}, () => {})).to.deep.equal({});
  });

  it("forgets everything on lock", async () => {
    const h = harness();
    h.vault.stored = { address: ADDRESS } as StoredSession;
    h.vault.held = credentialFor();

    expect(lock(h.ports)).to.deep.equal({});
    expect(h.vault.stored).to.equal(undefined);
    expect(h.vault.held).to.equal(undefined);
  });

  it("restores a session a killed tab left behind", async () => {
    const h = harness();
    await unlock(h.ports, {}, "hunter2", h.interaction);

    const restored = restore(h.ports);
    expect(restored.session?.address).to.equal(ADDRESS);
    expect(restored.session?.balance).to.equal(5n);
  });

  it("keeps a restored session when the node cannot be reached", async () => {
    const h = harness();
    h.ports.chain.balanceOf = async () => {
      throw new Error("fetch failed");
    };

    const state = openState();
    expect(await reconcile(h.ports, state)).to.deep.equal(state);
  });
});
