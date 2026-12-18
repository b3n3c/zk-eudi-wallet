import { parseAbi } from "viem";

/**
 * Hand-written ABIs, so this app has no build-time dependency on the blockchain
 * package. Events and functions are split so each constant has the shape
 * `getLogs({ events })` or `decodeFunctionData` wants.
 */

// EntryPoint v0.8 (the subset this app watches and decodes)

export const entryPointEventsAbi = parseAbi([
  "event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster, uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed)",
  "event AccountDeployed(bytes32 indexed userOpHash, address indexed sender, address factory, address paymaster)",
  "event UserOperationRevertReason(bytes32 indexed userOpHash, address indexed sender, uint256 nonce, bytes revertReason)",
]);

export const entryPointFunctionsAbi = parseAbi([
  "function handleOps((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature)[] ops, address beneficiary)",
]);

export const factoryEventsAbi = parseAbi([
  "event AccountCreated(address indexed account, bytes32 indexed salt)",
]);

export const factoryFunctionsAbi = parseAbi([
  "function createAccount(bytes32 identityCommitment, bytes32 issuerQx, bytes32 issuerQy) returns (address)",
  "function addStake(uint32 unstakeDelaySec) payable",
  "function getAccountAddress(bytes32 salt) view returns (address)",
]);

export const smartAccountSyncEventsAbi = parseAbi([
  "event TrustAnchorSynced(bytes32 indexed certIdHash, bytes32 qx, bytes32 qy, bool isActive)",
  "event IssuerSynced(bytes32 indexed issuerKeyHash, bytes32 indexed caIdHash, uint64 notAfter)",
]);

export const smartAccountFunctionsAbi = parseAbi([
  "function execute(address dest, uint256 value, bytes func)",
  "function executeBatch((address target, uint256 value, bytes data)[] calls)",
  "function seedIdentity(bytes32 commitment)",
  "function syncTrustAnchor(string certId)",
  "function syncIssuer(bytes32 qx, bytes32 qy)",
]);

/**
 * `certId` is `string indexed`, so the topic holds keccak256(bytes(certId))
 * rather than the string. certIds.ts builds a reverse lookup from the
 * deployment record so the UI can show the name anyway.
 */
export const trustRegistryEventsAbi = parseAbi([
  "event TrustAnchorStored(string indexed certId, bytes32 qx, bytes32 qy)",
  "event TrustAnchorRevoked(string indexed certId)",
  "event IssuerRegistered(bytes32 indexed issuerKeyHash, bytes32 indexed caIdHash, bytes32 qx, bytes32 qy, uint64 notAfter)",
]);

export const trustRegistryFunctionsAbi = parseAbi([
  "function setTrustAnchor(string certId, bytes32 qx, bytes32 qy, string pemData)",
  "function revokeTrustAnchor(string certId)",
  "function registerIssuer(bytes certificateDer, string caCertId) returns (bytes32)",
]);

/** Every function signature above, in one ABI, for labelling raw calldata. */
export const knownFunctionsAbi = [
  ...entryPointFunctionsAbi,
  ...factoryFunctionsAbi,
  ...smartAccountFunctionsAbi,
  ...trustRegistryFunctionsAbi,
];
