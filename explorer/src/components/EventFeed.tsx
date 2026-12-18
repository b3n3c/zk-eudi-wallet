import type { Transaction } from "../chain/types.js";
import { TransactionCard } from "./TransactionCard.js";

interface Props {
  transactions: Transaction[];
  blockTimes: ReadonlyMap<string, number>;
}

export function EventFeed({ transactions, blockTimes }: Props) {
  if (transactions.length === 0) {
    return (
      <div className="empty-state">
        Nothing on chain yet. Open the wallet and present a PID, or run a
        script against this deployment — every transaction this project's
        contracts see shows up here as it happens.
      </div>
    );
  }

  return (
    <div className="feed">
      {transactions.map((tx) => (
        <TransactionCard
          key={tx.hash}
          transaction={tx}
          blockTime={blockTimes.get(tx.blockNumber.toString())}
        />
      ))}
    </div>
  );
}
