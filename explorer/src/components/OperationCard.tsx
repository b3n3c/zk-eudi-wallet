import type { Operation } from "../chain/types.js";
import { ethAmount, gas, short } from "../format.js";
import { DecodedCallView } from "./DecodedCallView.js";
import { Field, StatusBadge } from "./Field.js";

interface Props {
  operation: Operation;
}

function describeCall(operation: Operation) {
  const call = operation.call;
  if (!call) return operation.success === undefined ? "…" : "no call decoded";
  switch (call.kind) {
    case "no-op":
      return "no execution — validation only";
    case "transfer": {
      const fn = call.call ? `${call.call.functionName}(…)` : undefined;
      if (call.value > 0n) {
        return fn
          ? `sent ${ethAmount(call.value)} to ${short(call.dest)}, calling ${fn}`
          : `sent ${ethAmount(call.value)} to ${short(call.dest)}`;
      }
      return fn ? `called ${fn} on ${short(call.dest)}` : `called ${short(call.dest)} (no value)`;
    }
    case "batch":
      return `batch of ${call.calls.length} call${call.calls.length === 1 ? "" : "s"}`;
    case "self-call":
      return call.call
        ? `account setting: ${call.call.functionName}(…)`
        : `account settings call (selector ${call.selector})`;
    case "unknown":
      return `unrecognized call (selector ${call.selector})`;
  }
}

/**
 * One ERC-4337 operation's decoded meaning, nested inside the transaction
 * card of the `handleOps` transaction that carried it.
 */
export function OperationCard({ operation }: Props) {
  const call = operation.call;

  return (
    <div className="sub-card">
      <div className="card-head">
        <div className="card-title">
          <span>⚙️ UserOperation</span>
          <StatusBadge status={operation.success} />
          {operation.deployed && <span className="badge">account deployed</span>}
        </div>
      </div>

      <div className="card-body">
        <Field label="account" mono>
          {short(operation.sender, 8, 6)}
        </Field>
        <Field label="what it did">{describeCall(operation)}</Field>
        {operation.actualGasUsed !== undefined && (
          <Field label="gas used">{gas(operation.actualGasUsed)}</Field>
        )}
        {operation.actualGasCost !== undefined && (
          <Field label="gas cost">{ethAmount(operation.actualGasCost)}</Field>
        )}
        {operation.revertReason && operation.revertReason !== "0x" && (
          <Field label="revert reason" mono>
            {short(operation.revertReason, 10, 6)}
          </Field>
        )}
      </div>

      {call && (call.kind === "transfer" || call.kind === "self-call") && call.call && (
        <div style={{ marginTop: "0.7rem" }}>
          <DecodedCallView call={call.call} />
        </div>
      )}
      {call && call.kind === "batch" && (
        <div className="nested-list" style={{ marginTop: "0.7rem" }}>
          {call.calls.map((entry, i) => (
            <div className="sub-card" key={i}>
              <Field label={`call ${i + 1} — target`} mono>
                {entry.target}
              </Field>
              {entry.value > 0n && (
                <Field label="value">{ethAmount(entry.value)}</Field>
              )}
              {entry.call ? (
                <DecodedCallView call={entry.call} />
              ) : (
                <span className="meta">no data, or not a call this app can decode</span>
              )}
            </div>
          ))}
        </div>
      )}

      <details className="raw-toggle">
        <summary>raw</summary>
        <div className="raw-grid">
          <Field label="userOpHash">{operation.userOpHash}</Field>
          <Field label="sender">{operation.sender}</Field>
          <Field label="nonce">{operation.nonce.toString()}</Field>
          {operation.factory && <Field label="factory">{operation.factory}</Field>}
        </div>
      </details>
    </div>
  );
}
