import type { Address, Hex } from "viem";

/** Where on chain something was seen: enough to order and de-duplicate it. */
export interface ChainPoint {
  blockNumber: bigint;
  logIndex: number;
  transactionHash: Hex;
}

/**
 * One decoded argument, formatted for display. `full` is only set when
 * `display` had to be truncated (a certificate, a signature).
 */
export interface DecodedParam {
  name: string;
  type: string;
  display: string;
  full?: string;
}

export interface DecodedFunctionCall {
  functionName: string;
  params: DecodedParam[];
}

/** What the operation's calldata turned out to be, decoded as far as it could be. */
export type DecodedCall =
  | { kind: "no-op" }
  | { kind: "transfer"; dest: Address; value: bigint; call?: DecodedFunctionCall }
  | { kind: "batch"; calls: { target: Address; value: bigint; call?: DecodedFunctionCall }[] }
  | { kind: "self-call"; selector: Hex; call?: DecodedFunctionCall }
  | { kind: "unknown"; selector: Hex };

/**
 * One ERC-4337 operation, assembled from however many logs it took
 * (`AccountDeployed`, `UserOperationRevertReason`, `UserOperationEvent`), keyed
 * by `userOpHash` and shown nested inside the {@link Transaction} that carried it.
 */
export interface Operation extends ChainPoint {
  kind: "operation";
  userOpHash: Hex;
  sender: Address;
  nonce: bigint;
  /** Unset until `UserOperationEvent` arrives. */
  success?: boolean;
  actualGasCost?: bigint;
  actualGasUsed?: bigint;
  deployed: boolean;
  factory?: Address;
  call?: DecodedCall;
  revertReason?: Hex;
}

export type RegistryEventName =
  | "AccountCreated"
  | "TrustAnchorStored"
  | "TrustAnchorRevoked"
  | "IssuerRegistered"
  | "TrustAnchorSynced"
  | "IssuerSynced";

/** Anything not part of the ERC-4337 operation lifecycle: registry and setup events. */
export interface RegistryEvent extends ChainPoint {
  kind: "registry";
  name: RegistryEventName;
  address: Address;
  args: Record<string, unknown>;
}

/**
 * Every transaction this chain has mined, exactly as it appears there.
 * `operations` and `registryEvents` are this app's interpretation, attached
 * where the logs support one; a transaction with neither still appears.
 */
export interface Transaction {
  kind: "transaction";
  hash: Hex;
  blockNumber: bigint;
  transactionIndex: number;
  from: Address;
  /** `null` for a contract-creation transaction. */
  to: Address | null;
  value: bigint;
  nonce: number;
  input: Hex;
  gasLimit: bigint;
  transactionType: string;
  gasPrice?: bigint;
  maxFeePerGas?: bigint;
  maxPriorityFeePerGas?: bigint;

  /** Everything below is only known once the receipt arrives. */
  status?: boolean;
  gasUsed?: bigint;
  effectiveGasPrice?: bigint;
  contractAddress?: Address | null;
  logCount?: number;

  decodedCall?: DecodedFunctionCall;

  operations: Operation[];
  registryEvents: RegistryEvent[];
}

/** `blockchain/deployments/<chainId>.json`. Extra fields are tolerated. */
export interface DeploymentRecord {
  chainId: number;
  entryPoint: Address;
  trustAnchorRegistry: Address;
  zkVerifier: Address;
  zkVerifierIsMock: boolean;
  accountFactory: Address;
  demoAccountIssuerId?: string;
  trustAnchors?: Array<{ certId: string; qx: Hex; qy: Hex; subject: string }>;
  [key: string]: unknown;
}

export type ConnectionStatus =
  | { phase: "connecting" }
  | { phase: "live"; chainId: number; latestBlock: bigint }
  | { phase: "error"; message: string };
