import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { formatEther } from "viem";

import { loadConfig, type AppConfig } from "./config.js";
import { restartCause, useLog } from "./useLog.js";
import { beginTimedRun, endTimedRun, reportInterruptedRun } from "./timing.js";
import { browserPorts } from "./wallet/browserPorts.js";
import type { Interaction } from "./wallet/ports.js";
import {
  lock as lockWallet,
  reconcile,
  refresh as refreshWallet,
  restore,
  send as sendFromWallet,
  unlock as unlockWallet,
  type WalletState,
} from "./wallet/wallet.js";
import { Unlock } from "./components/Unlock.js";
import { Wallet } from "./components/Wallet.js";
import { LogPanel } from "./components/LogPanel.js";

// Once per page load: a timed action the previous page did not live to finish.
reportInterruptedRun(restartCause());

/**
 * The wallet's screen: locked (only a PID opens it) or open. Opening is also
 * registration, since a credential and a passphrase imply the address. State
 * transitions live in `wallet/wallet.ts`.
 */
export function App() {
  const log = useLog();
  const [config] = useState<AppConfig | Error>(() => {
    try {
      return loadConfig();
    } catch (error) {
      return error instanceof Error ? error : new Error(String(error));
    }
  });

  const ports = useMemo(
    () => (config instanceof Error ? undefined : browserPorts(config)),
    [config],
  );

  // The wallet's own state, restored from whatever a killed tab left behind.
  const [wallet, setWallet] = useState<WalletState>(() =>
    ports ? restore(ports) : {},
  );
  const state = useRef(wallet);
  state.current = wallet;

  const [busy, setBusy] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();

  // A restored session is shown at once, then reconciled with the chain, so
  // there is no flash of the unlock screen.
  useEffect(() => {
    if (!ports) return;
    let live = true;
    void reconcile(ports, state.current).then((next) => {
      if (live) setWallet(next);
    });
    return () => {
      live = false;
    };
  }, [ports]);

  /** Hands one action the current state and stores what it returns. */
  const act = useCallback(
    async (
      label: string,
      work: (interaction: Interaction) => Promise<WalletState>,
    ) => {
      setBusy(label);
      setError(undefined);
      log.begin();
      beginTimedRun(label);
      let failure: string | undefined;
      try {
        setWallet(await work({ report: log.append }));
      } catch (caught) {
        const message =
          caught instanceof Error ? caught.message : String(caught);
        failure = message;
        setError(message);
        log.append(`Failed: ${message}`);
      } finally {
        endTimedRun(failure);
        log.end();
        setBusy(undefined);
      }
    },
    [log],
  );

  if (config instanceof Error || !ports) {
    const message =
      config instanceof Error ? config.message : "The frontend is not configured.";
    return (
      <main className="app">
        <h1>EUDI wallet</h1>
        <p className="error">{message}</p>
      </main>
    );
  }

  const unlock = (typed: string) =>
    act("Opening your wallet", (interaction) =>
      unlockWallet(ports, state.current, typed, interaction),
    );

  const send = (to: string, amount: string) =>
    act("Sending", (interaction) =>
      sendFromWallet(ports, state.current, to, amount, interaction),
    );

  const refresh = () =>
    act("Refreshing", async () => {
      const next = await refreshWallet(ports, state.current, () => {});
      if (next.session) {
        log.append(`Balance: ${formatEther(next.session.balance)} ETH`);
      }
      return next;
    });

  const lock = () => setWallet(lockWallet(ports));

  return (
    <main className="app">
      <header className="masthead">
        <h1>EUDI wallet</h1>
        <p>
          An account only its holder can open, and nobody can put a name to.
        </p>
      </header>

      {wallet.session ? (
        <Wallet
          session={wallet.session}
          busy={busy}
          onSend={send}
          onRefresh={refresh}
          onLock={lock}
        />
      ) : (
        <Unlock busy={busy} onUnlock={unlock} />
      )}

      {error && (
        <div className="notice error" role="alert">
          <strong>{error}</strong>
        </div>
      )}

      <LogPanel
        lines={log.lines}
        footer={`chain ${config.chain.id} · bundler ${config.bundlerUrl} · registry ${config.trustRegistry}`}
      />
    </main>
  );
}
