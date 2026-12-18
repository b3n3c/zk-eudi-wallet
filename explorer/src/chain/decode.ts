import { decodeFunctionData, type Address, type Hex, type PublicClient } from "viem";
import { entryPointFunctionsAbi, knownFunctionsAbi, smartAccountFunctionsAbi } from "./abis.js";
import type { DecodedCall, DecodedFunctionCall, DecodedParam } from "./types.js";

interface HandleOpsCall {
  ops: readonly { sender: Address; nonce: bigint; callData: Hex }[];
}

/** `handleOps` calldata, decoded once per transaction: a bundle can carry several operations. */
const handleOpsCache = new Map<Hex, HandleOpsCall | null>();

async function decodedHandleOps(
  client: PublicClient,
  txHash: Hex,
): Promise<HandleOpsCall | null> {
  const cached = handleOpsCache.get(txHash);
  if (cached !== undefined) return cached;

  let result: HandleOpsCall | null = null;
  try {
    const tx = await client.getTransaction({ hash: txHash });
    const decoded = decodeFunctionData({ abi: entryPointFunctionsAbi, data: tx.input });
    if (decoded.functionName === "handleOps") {
      result = { ops: decoded.args[0] };
    }
  } catch {
    // Not a handleOps call this app knows how to read.
    result = null;
  }

  handleOpsCache.set(txHash, result);
  return result;
}

/**
 * What this operation actually did, as far as decoding its calldata reveals.
 * The amount and the destination are never hidden by this design; only the
 * holder's identity is.
 */
export async function decodeOperationCall(
  client: PublicClient,
  txHash: Hex,
  sender: Address,
  nonce: bigint,
): Promise<DecodedCall | undefined> {
  const decoded = await decodedHandleOps(client, txHash);
  if (!decoded) return undefined;

  const op = decoded.ops.find(
    (candidate) =>
      candidate.sender.toLowerCase() === sender.toLowerCase() &&
      candidate.nonce === nonce,
  );
  if (!op) return undefined;

  return decodeExecuteCall(op.callData);
}

/** Above this, a value is shown truncated with the full form one click away. */
const LONG_VALUE_THRESHOLD = 100;

/**
 * One argument, rendered for a person: a plain decimal for numbers, a quoted
 * string for a Solidity `string`, hex for everything else, truncated with the
 * full value attached once it is long enough to swamp the row.
 */
function formatArgValue(type: string, value: unknown): { display: string; full?: string } {
  if (typeof value === "bigint") return { display: value.toLocaleString("en-US") };
  if (typeof value === "boolean") return { display: value ? "true" : "false" };

  if (type === "string" && typeof value === "string") {
    const quoted = JSON.stringify(value);
    if (quoted.length > LONG_VALUE_THRESHOLD) {
      return { display: `${JSON.stringify(value.slice(0, 60))}…`, full: value };
    }
    return { display: quoted };
  }

  if (typeof value === "string") {
    // address, bytesN, or dynamic bytes: viem always returns these 0x-hex.
    if (value.length > LONG_VALUE_THRESHOLD) {
      return {
        display: `${value.slice(0, 42)}… (${(value.length - 2) / 2} bytes)`,
        full: value,
      };
    }
    return { display: value };
  }

  if (Array.isArray(value)) {
    return { display: `${value.length} item${value.length === 1 ? "" : "s"}` };
  }
  if (value && typeof value === "object") return { display: "{…}" };
  return { display: String(value) };
}

/**
 * Any calldata, deciphered into a function name and its named arguments,
 * tried against every signature this app knows. Calldata this cannot decode
 * is not an error: it is shown in full as raw hex instead.
 */
export function decodeCalldata(input: Hex): DecodedFunctionCall | undefined {
  if (input === "0x" || input.length <= 2) return undefined;

  try {
    const decoded = decodeFunctionData({ abi: knownFunctionsAbi, data: input });
    const abiItem = knownFunctionsAbi.find(
      (item) => item.type === "function" && item.name === decoded.functionName,
    );

    // handleOps carries a full proof per operation, already decoded into the
    // nested UserOperation cards; repeating it here would be the same bytes again.
    if (decoded.functionName === "handleOps") {
      const [ops, beneficiary] = decoded.args as readonly [readonly unknown[], Address];
      const params: DecodedParam[] = [
        {
          name: "ops",
          type: "PackedUserOperation[]",
          display: `${ops.length} operation${ops.length === 1 ? "" : "s"} — decoded above`,
        },
        { name: "beneficiary", type: "address", display: beneficiary },
      ];
      return { functionName: "handleOps", params };
    }

    if (!abiItem || abiItem.type !== "function") {
      return { functionName: decoded.functionName, params: [] };
    }

    const args = decoded.args as readonly unknown[];
    const params: DecodedParam[] = abiItem.inputs.map((input, i) => {
      const { display, full } = formatArgValue(input.type, args[i]);
      return { name: input.name || `arg${i}`, type: input.type, display, full };
    });
    return { functionName: decoded.functionName, params };
  } catch {
    return undefined;
  }
}

function decodeExecuteCall(callData: Hex): DecodedCall {
  if (callData === "0x" || callData.length <= 2) return { kind: "no-op" };

  const selector = callData.slice(0, 10) as Hex;
  try {
    const decoded = decodeFunctionData({ abi: smartAccountFunctionsAbi, data: callData });
    if (decoded.functionName === "execute") {
      const [dest, value, func] = decoded.args;
      return { kind: "transfer", dest, value, call: decodeCalldata(func) };
    }
    if (decoded.functionName === "executeBatch") {
      const [calls] = decoded.args;
      return {
        kind: "batch",
        calls: calls.map((call) => ({
          target: call.target,
          value: call.value,
          call: decodeCalldata(call.data),
        })),
      };
    }
    // syncIssuer, or anything else the operation calls on the account directly.
    return { kind: "self-call", selector, call: decodeCalldata(callData) };
  } catch {
    return { kind: "unknown", selector };
  }
}
