import type { Address, Hex, Log, PublicClient } from "viem";
import {
  entryPointEventsAbi,
  factoryEventsAbi,
  smartAccountSyncEventsAbi,
  trustRegistryEventsAbi,
} from "./abis.js";
import { buildCertIdLookup } from "./certIds.js";
import { decodeCalldata, decodeOperationCall } from "./decode.js";
import type {
  ConnectionStatus,
  DeploymentRecord,
  Operation,
  RegistryEvent,
  RegistryEventName,
  Transaction,
} from "./types.js";

const POLL_MS = 1500;

export interface Watcher {
  stop: () => void;
}

export interface WatcherCallbacks {
  onStatus: (status: ConnectionStatus) => void;
  /** The full, current transaction map, called again after every change. */
  onItems: (transactions: ReadonlyMap<Hex, Transaction>) => void;
  /** Unix seconds by block number (as a string key), grown as blocks are seen. */
  onBlockTimes: (times: ReadonlyMap<string, number>) => void;
}

/**
 * Polls rather than subscribes: `eth_subscribe` is not guaranteed on every
 * node, and polling with an explicit block window makes the very first call
 * double as backfill through the same code path.
 */
export function startWatching(
  client: PublicClient,
  deployment: DeploymentRecord,
  callbacks: WatcherCallbacks,
): Watcher {
  let stopped = false;
  let nextFromBlock = 0n;
  const transactions = new Map<Hex, Transaction>();
  const blockTimes = new Map<string, number>();
  const certLookup = buildCertIdLookup(deployment);

  const decodeCache = new Map<string, boolean>();

  /** Timestamps for every block a batch of logs touched, fetched once each. */
  async function fetchBlockTimes(blocks: Iterable<bigint>) {
    const unseen = [...new Set(blocks)].filter((b) => !blockTimes.has(b.toString()));
    if (unseen.length === 0) return;

    const fetched = await Promise.all(
      unseen.map(async (blockNumber) => {
        try {
          const block = await client.getBlock({ blockNumber });
          return [blockNumber, Number(block.timestamp)] as const;
        } catch {
          return null;
        }
      }),
    );
    for (const entry of fetched) {
      if (entry) blockTimes.set(entry[0].toString(), entry[1]);
    }
    if (fetched.some(Boolean)) callbacks.onBlockTimes(blockTimes);
  }

  /**
   * Every transaction mined in `[fromBlock, toBlock]`, so that the log
   * decoding below always has a `Transaction` in the map to attach to. One
   * `getBlock` per block plus one receipt per transaction: fine for a local
   * devnet, not the shape you would want against a busy public chain.
   */
  async function fetchTransactions(fromBlock: bigint, toBlock: bigint) {
    const blockNumbers: bigint[] = [];
    for (let n = fromBlock; n <= toBlock; n++) blockNumbers.push(n);

    const blocks = await Promise.all(
      blockNumbers.map((blockNumber) =>
        client.getBlock({ blockNumber, includeTransactions: true }),
      ),
    );

    const rawTxs = blocks.flatMap((block) => block.transactions);
    const receipts = await Promise.all(
      rawTxs.map((tx) =>
        client.getTransactionReceipt({ hash: tx.hash }).catch(() => null),
      ),
    );

    rawTxs.forEach((tx, i) => {
      const receipt = receipts[i];
      const transaction: Transaction = {
        kind: "transaction",
        hash: tx.hash,
        blockNumber: tx.blockNumber ?? 0n,
        transactionIndex: tx.transactionIndex ?? 0,
        from: tx.from,
        to: tx.to ?? null,
        value: tx.value,
        nonce: tx.nonce,
        input: tx.input,
        gasLimit: tx.gas,
        transactionType: String(tx.type ?? "legacy"),
        gasPrice: tx.gasPrice,
        maxFeePerGas: tx.maxFeePerGas,
        maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
        status: receipt ? receipt.status === "success" : undefined,
        gasUsed: receipt?.gasUsed,
        effectiveGasPrice: receipt?.effectiveGasPrice,
        contractAddress: receipt?.contractAddress ?? null,
        logCount: receipt?.logs.length,
        decodedCall: decodeCalldata(tx.input),
        operations: [],
        registryEvents: [],
      };
      transactions.set(tx.hash, transaction);
    });
  }

  /** The Transaction a log belongs to. Always already fetched by the time this runs. */
  function transactionFor(hash: Hex): Transaction {
    const existing = transactions.get(hash);
    if (existing) return existing;
    // Defensive only: fetchTransactions covers the same range the log queries do.
    const fallback: Transaction = {
      kind: "transaction",
      hash,
      blockNumber: 0n,
      transactionIndex: 0,
      from: "0x0000000000000000000000000000000000000000",
      to: null,
      value: 0n,
      nonce: 0,
      input: "0x",
      gasLimit: 0n,
      transactionType: "legacy",
      operations: [],
      registryEvents: [],
    };
    transactions.set(hash, fallback);
    return fallback;
  }

  function pushRegistry(log: Log, name: RegistryEventName, args: Record<string, unknown>) {
    const resolved = { ...args };
    // Recover a human certId from its hash where the deployment record allows.
    for (const field of ["certId", "certIdHash", "caIdHash"] as const) {
      const value = resolved[field];
      if (typeof value === "string" && certLookup.has(value as Hex)) {
        resolved[`${field}Name`] = certLookup.get(value as Hex);
      }
    }

    const event: RegistryEvent = {
      kind: "registry",
      name,
      address: log.address,
      args: resolved,
      blockNumber: log.blockNumber ?? 0n,
      logIndex: log.logIndex ?? 0,
      transactionHash: (log.transactionHash ?? "0x") as Hex,
    };
    transactionFor(event.transactionHash).registryEvents.push(event);
  }

  function getOrCreateOperation(userOpHash: Hex, log: Log, sender: Address): Operation {
    const tx = transactionFor((log.transactionHash ?? "0x") as Hex);
    const existing = tx.operations.find((op) => op.userOpHash === userOpHash);
    if (existing) {
      existing.logIndex = Math.min(existing.logIndex, log.logIndex ?? 0);
      return existing;
    }

    const fresh: Operation = {
      kind: "operation",
      userOpHash,
      sender,
      nonce: 0n,
      deployed: false,
      blockNumber: log.blockNumber ?? 0n,
      logIndex: log.logIndex ?? 0,
      transactionHash: tx.hash,
    };
    tx.operations.push(fresh);
    return fresh;
  }

  function requestCallDecode(operation: Operation) {
    const cacheKey = `${operation.transactionHash}:${operation.nonce}`;
    if (decodeCache.has(cacheKey)) return;
    decodeCache.set(cacheKey, true);

    decodeOperationCall(client, operation.transactionHash, operation.sender, operation.nonce)
      .then((call) => {
        if (stopped || !call) return;
        operation.call = call;
        callbacks.onItems(transactions);
      })
      .catch(() => {
        // Best-effort enrichment; the card is complete without it.
      });
  }

  async function pullRange(fromBlock: bigint, toBlock: bigint) {
    await fetchTransactions(fromBlock, toBlock);

    const [accountCreated, registry, entryPointLogs, accountSync] = await Promise.all([
      client.getLogs({
        address: deployment.accountFactory,
        event: factoryEventsAbi[0],
        fromBlock,
        toBlock,
      }),
      client.getLogs({
        address: deployment.trustAnchorRegistry,
        events: trustRegistryEventsAbi,
        fromBlock,
        toBlock,
      }),
      client.getLogs({
        address: deployment.entryPoint,
        events: entryPointEventsAbi,
        fromBlock,
        toBlock,
      }),
      // No address filter: every ZkEudiSmartAccount is a different address,
      // discovered only as AccountCreated fires. Fine on a private devnet.
      client.getLogs({ events: smartAccountSyncEventsAbi, fromBlock, toBlock }),
    ]);

    for (const log of accountCreated) {
      pushRegistry(log, "AccountCreated", log.args as Record<string, unknown>);
    }

    for (const log of registry) {
      pushRegistry(log, log.eventName as RegistryEventName, log.args as Record<string, unknown>);
    }

    for (const log of accountSync) {
      pushRegistry(log, log.eventName as RegistryEventName, log.args as Record<string, unknown>);
    }

    // UserOperationEvent last: it carries the sender/nonce the calldata decode
    // needs, so the other EntryPoint events should already be on the operation.
    for (const log of entryPointLogs.filter((l) => l.eventName === "AccountDeployed")) {
      const args = log.args as { userOpHash: Hex; sender: Address; factory: Address };
      const op = getOrCreateOperation(args.userOpHash, log, args.sender);
      op.deployed = true;
      op.factory = args.factory;
    }
    for (const log of entryPointLogs.filter((l) => l.eventName === "UserOperationRevertReason")) {
      const args = log.args as { userOpHash: Hex; sender: Address; nonce: bigint; revertReason: Hex };
      const op = getOrCreateOperation(args.userOpHash, log, args.sender);
      op.nonce = args.nonce;
      op.revertReason = args.revertReason;
    }
    for (const log of entryPointLogs.filter((l) => l.eventName === "UserOperationEvent")) {
      const args = log.args as {
        userOpHash: Hex;
        sender: Address;
        nonce: bigint;
        success: boolean;
        actualGasCost: bigint;
        actualGasUsed: bigint;
      };
      const op = getOrCreateOperation(args.userOpHash, log, args.sender);
      op.nonce = args.nonce;
      op.success = args.success;
      op.actualGasCost = args.actualGasCost;
      op.actualGasUsed = args.actualGasUsed;
      requestCallDecode(op);
    }

    const allLogs = [...accountCreated, ...registry, ...entryPointLogs, ...accountSync];
    await fetchBlockTimes([
      ...allLogs.map((log) => log.blockNumber ?? 0n),
      ...[...transactions.values()]
        .filter((tx) => tx.blockNumber >= fromBlock && tx.blockNumber <= toBlock)
        .map((tx) => tx.blockNumber),
    ]);
  }

  async function tick() {
    if (stopped) return;
    try {
      const latest = await client.getBlockNumber();
      if (latest >= nextFromBlock) {
        await pullRange(nextFromBlock, latest);
        nextFromBlock = latest + 1n;
        callbacks.onItems(transactions);
      }
      if (!stopped) {
        callbacks.onStatus({ phase: "live", chainId: deployment.chainId, latestBlock: latest });
      }
    } catch (error) {
      if (!stopped) {
        callbacks.onStatus({
          phase: "error",
          message: error instanceof Error ? error.message : String(error),
        });
      }
    } finally {
      if (!stopped) setTimeout(tick, POLL_MS);
    }
  }

  void tick();

  return {
    stop() {
      stopped = true;
    },
  };
}
