import { useCallback, useEffect, useRef, useState } from "react";
import type { PublicClient } from "viem";
import { clientFor, probeChainId } from "./chain/client.js";
import { fetchDeployment } from "./chain/deployment.js";
import { startWatching, type Watcher } from "./chain/watcher.js";
import type { ConnectionStatus, DeploymentRecord, Transaction } from "./chain/types.js";
import { rpcUrl } from "./config.js";
import { Header } from "./components/Header.js";
import { EventFeed } from "./components/EventFeed.js";

/** Newest first: by block, then by position within the block. */
function sortFeed(transactions: ReadonlyMap<string, Transaction>): Transaction[] {
  return [...transactions.values()].sort((a, b) => {
    if (a.blockNumber !== b.blockNumber) return a.blockNumber > b.blockNumber ? -1 : 1;
    return b.transactionIndex - a.transactionIndex;
  });
}

export function App() {
  const [status, setStatus] = useState<ConnectionStatus>({ phase: "connecting" });
  const [deployment, setDeployment] = useState<DeploymentRecord | null>(null);
  const [deploymentError, setDeploymentError] = useState<string | null>(null);
  const [items, setItems] = useState<Transaction[]>([]);
  const [blockTimes, setBlockTimes] = useState<ReadonlyMap<string, number>>(new Map());
  const [reloadTick, setReloadTick] = useState(0);

  const clientRef = useRef<PublicClient | null>(null);
  const watcherRef = useRef<Watcher | null>(null);

  useEffect(() => {
    let cancelled = false;
    setStatus({ phase: "connecting" });
    setDeploymentError(null);
    setItems([]);
    setBlockTimes(new Map());
    watcherRef.current?.stop();

    (async () => {
      const url = await rpcUrl();
      const chainId = await probeChainId(url);
      if (cancelled) return;

      const client = clientFor(url, chainId);
      clientRef.current = client;

      const record = await fetchDeployment(chainId);
      if (cancelled) return;
      setDeployment(record);

      watcherRef.current = startWatching(client, record, {
        onStatus: (next) => !cancelled && setStatus(next),
        onItems: (next) => !cancelled && setItems(sortFeed(next)),
        onBlockTimes: (next) => !cancelled && setBlockTimes(new Map(next)),
      });
    })().catch((error) => {
      if (cancelled) return;
      setDeploymentError(error instanceof Error ? error.message : String(error));
      setStatus({ phase: "error", message: "no deployment" });
    });

    return () => {
      cancelled = true;
      watcherRef.current?.stop();
    };
  }, [reloadTick]);

  const reload = useCallback(() => setReloadTick((tick) => tick + 1), []);

  return (
    <div className="app">
      <Header status={status} />

      {deploymentError && (
        <div className="error-banner">
          {deploymentError}
          <div style={{ marginTop: "0.6rem" }}>
            <button type="button" className="pill" onClick={reload}>
              Retry
            </button>
          </div>
        </div>
      )}

      {deployment && (
        <div className="status-line">
          factory {deployment.accountFactory} · registry {deployment.trustAnchorRegistry}
          <button type="button" className="pill" onClick={reload}>
            ⟳ Reload deployment
          </button>
        </div>
      )}

      <EventFeed transactions={items} blockTimes={blockTimes} />
    </div>
  );
}
