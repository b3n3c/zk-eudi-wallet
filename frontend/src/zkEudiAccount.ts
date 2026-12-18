import {
  encodeFunctionData,
  parseAbi,
  type Address,
  type Chain,
  type Client,
  type Hex,
  type Transport,
} from "viem";
import { readContract } from "viem/actions";
import {
  entryPoint08Abi,
  entryPoint08Address,
  getUserOperationHash,
  toSmartAccount,
} from "viem/account-abstraction";
import { computeNullifier } from "@zk-eudi/proof-inputs";

import { capture } from "./capture.js";
import { generateIdentityProofSignature, stubSignature } from "./prover.js";
import type { PidCredential } from "./pidCredential.js";
import { timed } from "./timing.js";

const factoryAbi = parseAbi([
  "function createAccount(bytes32 identityCommitment, bytes32 issuerQx, bytes32 issuerQy) returns (address)",
  "function getAccountAddress(bytes32 salt) view returns (address)",
]);

const accountAbi = parseAbi([
  "function execute(address dest, uint256 value, bytes func)",
]);

const registryAbi = parseAbi([
  "function getPublicKey(string certId) view returns (bytes32 qx, bytes32 qy, bool isActive)",
  "function getIssuer(bytes32 qx, bytes32 qy) view returns (bytes32 caIdHash, uint64 notBefore, uint64 notAfter, bool isKnown)",
]);

/** Who an account belongs to, known before any wallet is asked. */
export interface AccountIdentity {
  /** `Poseidon2(identity, len, passphrase)`, and the CREATE2 salt. */
  commitment: Hex;
  /** The credential-signing key the registry has verified a certificate for. */
  issuerQx: Hex;
  issuerQy: Hex;
}

export interface ZkEudiAccountConfig {
  /** Public client pointed at the chain the account lives on. */
  client: Client<Transport, Chain, undefined>;
  /** ZkEudiAccountFactory address from blockchain/deployments/<chainId>.json. */
  factoryAddress: Address;
  /** TrustAnchorRegistry address from the same file. */
  registryAddress: Address;
  /** Who this account belongs to, derived when the wallet was opened. */
  identity: AccountIdentity;
  /**
   * Asks the wallet for a presentation whose key-binding JWT commits to
   * `userOpHash`. Called from `signUserOperation`, the first moment the hash exists.
   */
  requestCredential: (userOpHash: Hex) => Promise<PidCredential>;
  /** The holder's secret, which together with the credential determines the address. */
  passphrase: Hex;
  /** Called as proving progresses. See `sendPidUserOp`. */
  onProgress?: (line: string) => void;
}

/**
 * viem SmartAccount implementation for ZkEudiSmartAccount.
 *
 * The only unusual override is `signUserOperation`, which returns a ZK proof
 * produced by the Noir circuit over the userOpHash instead of an ECDSA
 * signature. Everything else follows the normal ERC-4337 shape, which lets an
 * off-the-shelf bundler handle the account.
 */
export async function toZkEudiSmartAccount(config: ZkEudiAccountConfig) {
  const { client, factoryAddress, registryAddress, identity } = config;

  // The CREATE2 salt *is* the identity commitment, which is what makes this a
  // wallet rather than a fresh account per presentation.
  const salt = identity.commitment;

  // The registry is asked whether it has verified a certificate for this
  // exact key, not whether some label maps to it.
  const [, , , isKnown] = await readContract(client, {
    abi: registryAbi,
    address: registryAddress,
    functionName: "getIssuer",
    args: [identity.issuerQx, identity.issuerQy],
  });

  if (!isKnown) {
    // Nothing to present: this account was built from a commitment, not from a
    // credential. The wallet registers the issuer while it still holds one, so
    // reaching here means the two are looking at different registries.
    throw new Error(
      `The registry has never verified a certificate for this account's ` +
        `issuer key.\n\n  issuer key: ${identity.issuerQx}\n\n` +
        `An issuer is registered from a presentation, and this account does ` +
        `not have one. Open the wallet again to get one.`,
    );
  }

  const accountAddress = await readContract(client, {
    abi: factoryAbi,
    address: factoryAddress,
    functionName: "getAccountAddress",
    args: [salt],
  });

  return toSmartAccount({
    client,

    entryPoint: {
      abi: entryPoint08Abi,
      address: entryPoint08Address,
      version: "0.8",
    },

    async getAddress() {
      return accountAddress;
    },

    /**
     * initCode for the first UserOperation. viem stops sending this once
     * `isDeployed()` reports true. `createAccount` also seeds the account's
     * own copy of this issuer's key, which is all validation ever reads.
     */
    async getFactoryArgs() {
      return {
        factory: factoryAddress,
        factoryData: encodeFunctionData({
          abi: factoryAbi,
          functionName: "createAccount",
          args: [salt, identity.issuerQx, identity.issuerQy],
        }),
      };
    },

    async encodeCalls(calls) {
      if (calls.length !== 1) {
        throw new Error(
          "ZkEudiSmartAccount only exposes execute(); add executeBatch() to the " +
            "contract before batching calls.",
        );
      }
      const [call] = calls;
      return encodeFunctionData({
        abi: accountAbi,
        functionName: "execute",
        args: [call!.to, call!.value ?? 0n, call!.data ?? "0x"],
      });
    },

    /** Placeholder of the right length, so `preVerificationGas` is priced correctly. */
    async getStubSignature() {
      return stubSignature();
    },

    /** Produces the ZK proof that stands in for a signature. */
    async signUserOperation(parameters) {
      return timed("sign_user_operation", async () => {
        const { chainId = client.chain.id, ...userOperation } = parameters;
        const sender = userOperation.sender ?? (await this.getAddress());

        const userOpHash = getUserOperationHash({
          chainId,
          entryPointAddress: entryPoint08Address,
          entryPointVersion: "0.8",
          userOperation: { ...userOperation, sender },
        });

        // What the hash covers. The signature is still the stub; the real one
        // is the proof this call returns (09-signature.hex). `account` is
        // viem's handle on this object, not a field of the operation.
        capture("01-user-operation.json", {
          chainId,
          entryPoint: entryPoint08Address,
          userOpHash,
          userOperation: {
            ...userOperation,
            sender,
            account: undefined,
            signature: undefined,
          },
        });

        // Only now does the hash exist, so only now can the wallet be asked to
        // consent to it. The presentation carries a key-binding JWT whose nonce
        // is this hash.
        const credential = await config.requestCredential(userOpHash);

        // The circuit derives this itself and asserts the equality.
        const nullifier = (await computeNullifier(
          credential.identitySecret,
          userOpHash,
        )) as Hex;

        return generateIdentityProofSignature({
          presentation: credential.presentation,
          userOpHash,
          issuerQx: credential.issuerQx,
          issuerQy: credential.issuerQy,
          nullifier,
          identitySecret: credential.identitySecret,
          passphrase: config.passphrase,
          onProgress: config.onProgress,
        });
      });
    },

    // The account authenticates with a ZK proof over a UserOperation, so
    // there is nothing meaningful to sign for a bare message or typed data.
    async signMessage(): Promise<Hex> {
      throw new Error("ZkEudiSmartAccount does not support ERC-191 signing");
    },
    async signTypedData(): Promise<Hex> {
      throw new Error("ZkEudiSmartAccount does not support ERC-712 signing");
    },
  });
}
