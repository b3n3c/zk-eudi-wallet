import type { Transaction } from "../chain/types.js";
import { ethAmount, gas, gwei, short, timeOf } from "../format.js";
import { DecodedCallView } from "./DecodedCallView.js";
import { Field, StatusBadge } from "./Field.js";
import { OperationCard } from "./OperationCard.js";
import { RegistryRow } from "./RegistryRow.js";

interface Props {
  transaction: Transaction;
  blockTime: number | undefined;
}

/** What a transaction is, in one line. */
function summarize(tx: Transaction): string {
  if (tx.to === null) {
    return tx.contractAddress
      ? `contract creation → ${short(tx.contractAddress, 8, 6)}`
      : "contract creation";
  }
  if (tx.decodedCall) return `called ${tx.decodedCall.functionName}(…)`;
  if (tx.input === "0x" || tx.input.length <= 2) {
    return tx.value > 0n ? "plain transfer" : "call, no data";
  }
  return `unrecognized call (selector ${tx.input.slice(0, 10)})`;
}

function gasPriceLine(tx: Transaction): string | undefined {
  if (tx.effectiveGasPrice !== undefined) return gwei(tx.effectiveGasPrice);
  if (tx.maxFeePerGas !== undefined) return `max ${gwei(tx.maxFeePerGas)}`;
  if (tx.gasPrice !== undefined) return gwei(tx.gasPrice);
  return undefined;
}

/**
 * Every transaction exactly as the chain recorded it, with this app's
 * interpretation (operations, registry events) nested inside where the logs
 * support one. A transaction with neither still gets a full card.
 */
export function TransactionCard({ transaction, blockTime }: Props) {
  const gasPrice = gasPriceLine(transaction);

  return (
    <div className="card">
      <div className="card-head">
        <div className="card-title">
          <span>🧾 Transaction</span>
          <StatusBadge status={transaction.status} failLabel="reverted" />
        </div>
        <span className="meta">
          block {transaction.blockNumber.toString()}#{transaction.transactionIndex} ·{" "}
          {timeOf(blockTime)} · {short(transaction.hash)}
        </span>
      </div>

      <div className="card-body">
        <Field label="from → to" mono>
          {short(transaction.from, 8, 6)} →{" "}
          {transaction.to ? short(transaction.to, 8, 6) : "(contract creation)"}
        </Field>
        <Field label="what it did">{summarize(transaction)}</Field>
        {transaction.value > 0n && (
          <Field label="value">{ethAmount(transaction.value)}</Field>
        )}
        {transaction.gasUsed !== undefined && (
          <Field label="gas used / limit">
            {gas(transaction.gasUsed)} / {gas(transaction.gasLimit)}
          </Field>
        )}
        {gasPrice && <Field label="gas price">{gasPrice}</Field>}
        <Field label="nonce">{transaction.nonce}</Field>
      </div>

      {transaction.operations.length > 0 && (
        <div className="nested-list">
          {transaction.operations.map((op) => (
            <OperationCard key={op.userOpHash} operation={op} />
          ))}
        </div>
      )}

      {transaction.registryEvents.length > 0 && (
        <div className="nested-list">
          {transaction.registryEvents.map((event, i) => (
            <RegistryRow key={`${event.transactionHash}:${event.logIndex}:${i}`} event={event} />
          ))}
        </div>
      )}

      <details className="raw-toggle">
        <summary>raw transaction</summary>
        <div className="raw-grid">
          <Field label="hash">{transaction.hash}</Field>
          <Field label="from">{transaction.from}</Field>
          <Field label="to">{transaction.to ?? "null (contract creation)"}</Field>
          {transaction.contractAddress && (
            <Field label="contract created">{transaction.contractAddress}</Field>
          )}
          <Field label="type">{transaction.transactionType}</Field>
          <Field label="nonce">{transaction.nonce}</Field>
          <Field label="value">{transaction.value.toString()} wei</Field>
          <Field label="gas limit">{transaction.gasLimit.toString()}</Field>
          {transaction.gasUsed !== undefined && (
            <Field label="gas used">{transaction.gasUsed.toString()}</Field>
          )}
          {transaction.effectiveGasPrice !== undefined && (
            <Field label="effective gas price">
              {transaction.effectiveGasPrice.toString()} wei
            </Field>
          )}
          {transaction.maxFeePerGas !== undefined && (
            <Field label="max fee per gas">{transaction.maxFeePerGas.toString()} wei</Field>
          )}
          {transaction.maxPriorityFeePerGas !== undefined && (
            <Field label="max priority fee">
              {transaction.maxPriorityFeePerGas.toString()} wei
            </Field>
          )}
          {transaction.gasPrice !== undefined && (
            <Field label="gas price">{transaction.gasPrice.toString()} wei</Field>
          )}
          {transaction.logCount !== undefined && (
            <Field label="logs emitted">{transaction.logCount}</Field>
          )}
        </div>
        {transaction.decodedCall && (
          <div style={{ marginTop: "0.7rem" }}>
            <DecodedCallView call={transaction.decodedCall} />
          </div>
        )}
        <div className="field" style={{ marginTop: "0.6rem" }}>
          <span className="label">
            raw input calldata ({(transaction.input.length - 2) / 2} bytes)
          </span>
          <pre className="hex-dump">{transaction.input}</pre>
        </div>
      </details>
    </div>
  );
}
