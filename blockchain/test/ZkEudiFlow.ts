import { expect } from "chai";
import { network } from "hardhat";
import {
  PUBLIC_INPUT_COUNT,
  computeIdentityCommitment,
  computeNullifier,
  packIdentity,
  locateIdentity,
  publicInputsFor,
  toHex32,
} from "@zk-eudi/proof-inputs";

import {
  attachKeyBinding,
  createSyntheticCredential,
} from "../scripts/lib/credential.js";
import {
  encodeSignature,
  executeCircuit,
  proveIdentity,
  shutdownProver,
} from "../scripts/lib/proof.js";
import { deployHonkVerifier } from "../scripts/lib/verifier.js";

const { ethers, networkHelpers } = await network.create();

type Credential = Awaited<ReturnType<typeof createSyntheticCredential>>;

/** The certification authority above the issuer, as the registry knows it. */
const CA_ID = "pidissuerca02_test";

/** Private per-user value. Freshens the nullifier; not the account address. */
const IDENTITY_SECRET = toHex32(0x42n);

/**
 * What the holder remembers. The account address is
 * `Poseidon2(administrative number, length, passphrase)`, so this is what
 * stops the address being computable by anyone who knows the number.
 */
const PASSPHRASE = toHex32(0xc0ffeen);

/**
 * Byte length of the identity disclosure, which the commitment folds in.
 * Taken from the credential because it depends on the identifier's length
 * and on whether the issuer writes `", "` or `","`.
 */
function identityDisclosureLength(presentation: string): number {
  for (const disclosure of presentation.trim().split("~").slice(1)) {
    if (!disclosure) continue;
    const bytes = Buffer.from(disclosure, "base64url");
    try {
      if (JSON.parse(bytes.toString())[1] === "personal_administrative_number") {
        return bytes.length;
      }
    } catch {
      // A key-binding JWT, not a disclosure.
    }
  }
  throw new Error("the credential has no personal_administrative_number");
}

const issuerCacheKey = (credential: Credential) =>
  ethers.solidityPackedKeccak256(
    ["bytes32", "bytes32"],
    [credential.issuerQx, credential.issuerQy],
  );

const derHex = (base64: string) =>
  "0x" + Buffer.from(base64, "base64").toString("hex");

/**
 * End to end: a P-256 credential goes in, a UserOperation comes out the far
 * side of a real EntryPoint. Nothing is mocked except the credential itself.
 *
 * Proving is slow, so the suite shares one proof produced in `before` and each
 * test asserts a different property of it.
 */
describe("ZK-EUDI wallet", function () {
  this.timeout(15 * 60 * 1000);

  const VERIFICATION_GAS_LIMIT = 8_000_000n;
  const CALL_GAS_LIMIT = 500_000n;
  const PRE_VERIFICATION_GAS = 200_000n;

  const TRANSFER_VALUE = ethers.parseEther("0.25");

  let entryPoint: any;
  let registry: any;
  let verifier: any;
  let factory: any;
  let account: any;
  let referenceAccount: any;

  let credential: Credential;
  let recipient: string;
  let identityCommitment: string;
  let credentialExpiry: number;
  let accountAddress: string;
  let userOp: any;
  let userOpHash: string;
  let nullifier: string;
  let proof: Uint8Array;
  let signature: string;

  /** The half of the public inputs that is about *who*, not about the operation. */
  const identityInputs = () => ({
    identityCommitment,
    credentialExpiry,
  });

  /** Everything the prover needs for one operation over one credential. */
  const proveParamsFor = (
    opHash: string,
    opNullifier: string,
    presented: Credential = credential,
    presentation: string = presented.presentation,
    passphrase: string = PASSPHRASE,
  ) => ({
    presentation,
    holderKey: presented.holderKey.privateKey,
    userOpHash: opHash,
    issuerQx: presented.issuerQx,
    issuerQy: presented.issuerQy,
    nullifier: opNullifier,
    identitySecret: IDENTITY_SECRET,
    passphrase,
  });

  /** ERC-4337 v0.7 packs two uint128 gas values into one bytes32. */
  const pack = (hi: bigint, lo: bigint) =>
    ethers.solidityPacked(["uint128", "uint128"], [hi, lo]);

  /** `execute` only listens to the EntryPoint, so borrow its identity. */
  const asEntryPoint = async () => {
    const entryPointAddress = await entryPoint.getAddress();
    await networkHelpers.setBalance(entryPointAddress, ethers.parseEther("1"));
    return ethers.getImpersonatedSigner(entryPointAddress);
  };

  before(async function () {
    entryPoint = await ethers.deployContract("EntryPointLocal");
    registry = await ethers.deployContract("TrustAnchorRegistry");
    ({ verifier } = await deployHonkVerifier(ethers));
    factory = await ethers.deployContract("ZkEudiAccountFactory", [
      await entryPoint.getAddress(),
      await registry.getAddress(),
      await verifier.getAddress(),
    ]);

    // The factory reads the registry while seeding a new account, which
    // ERC-7562 only permits for a staked factory.
    await (
      await factory.addStake(86_400, { value: ethers.parseEther("0.1") })
    ).wait();

    // Only so the pure `publicInputsFor` can be called before the user's
    // counterfactual account exists.
    referenceAccount = await ethers.deployContract("ZkEudiSmartAccount", [
      await entryPoint.getAddress(),
      await registry.getAddress(),
      await verifier.getAddress(),
    ]);

    credential = await createSyntheticCredential();

    // The owner admits the certification authority: the governance step.
    await (
      await registry.setTrustAnchor(
        CA_ID,
        credential.caQx,
        credential.caQy,
        credential.caPem,
      )
    ).wait();

    // Anyone may then present the issuer's certificate; the registry verifies
    // the CA's signature over it on-chain.
    await (
      await registry.registerIssuer(derHex(credential.certificateDer), CA_ID)
    ).wait();

    // The user's counterfactual account. Its address is the commitment.
    identityCommitment = await computeIdentityCommitment({
      identityValue: credential.administrativeNumber,
      identityJsonLength: identityDisclosureLength(credential.presentation),
      passphrase: PASSPHRASE,
    });
    const salt = identityCommitment;
    accountAddress = await factory.getAccountAddress(salt);
    account = await ethers.getContractAt("ZkEudiSmartAccount", accountAddress);

    // No paymaster here, so the account pays its own prefund.
    await networkHelpers.setBalance(accountAddress, ethers.parseEther("10"));

    // A plain transfer to an address nobody has used, so its balance is
    // exactly what this suite sent it.
    recipient = ethers.Wallet.createRandom().address;
    const callData = new ethers.Interface([
      "function execute(address dest, uint256 value, bytes func)",
    ]).encodeFunctionData("execute", [recipient, TRANSFER_VALUE, "0x"]);

    userOp = {
      sender: accountAddress,
      nonce: await entryPoint.getNonce(accountAddress, 0),
      initCode: ethers.concat([
        await factory.getAddress(),
        factory.interface.encodeFunctionData("createAccount", [
          salt,
          credential.issuerQx,
          credential.issuerQy,
        ]),
      ]),
      callData,
      accountGasLimits: pack(VERIFICATION_GAS_LIMIT, CALL_GAS_LIMIT),
      preVerificationGas: PRE_VERIFICATION_GAS,
      gasFees: pack(
        ethers.parseUnits("1", "gwei"),
        ethers.parseUnits("20", "gwei"),
      ),
      paymasterAndData: "0x",
      signature: "0x",
    };

    // The EntryPoint is the authority on this hash.
    userOpHash = await entryPoint.getUserOpHash(userOp);
    nullifier = await computeNullifier(IDENTITY_SECRET, userOpHash);

    const started = Date.now();
    let signingInputLength: number;
    ({ proof, signingInputLength, credentialExpiry } = await proveIdentity(
      proveParamsFor(userOpHash, nullifier),
    ));
    console.log(
      `        SD-JWT signing input ${signingInputLength} bytes; ` +
        `proved in ${((Date.now() - started) / 1000).toFixed(1)}s, ${proof.length} bytes`,
    );

    signature = encodeSignature({
      proof,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier,
      credentialExpiry,
    });
    userOp.signature = signature;
  });

  after(async function () {
    await shutdownProver();
  });

  it("agrees with Solidity on the public input layout", async function () {
    const identity = identityInputs();
    const fromSolidity: string[] = await referenceAccount.publicInputsFor(
      userOpHash,
      credential.issuerQx,
      credential.issuerQy,
      nullifier,
      identity.identityCommitment,
      identity.credentialExpiry,
    );
    const fromProver = publicInputsFor({
      userOpHash,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier,
      ...identityInputs(),
    });

    expect(fromSolidity.length).to.equal(PUBLIC_INPUT_COUNT);
    expect(fromSolidity.map((x) => x.toLowerCase())).to.deep.equal(fromProver);
  });

  it("verifies the proof against the generated verifier", async function () {
    const publicInputs = publicInputsFor({
      userOpHash,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier,
      ...identityInputs(),
    });

    expect(await verifier.verify(proof, publicInputs)).to.equal(true);

    // The number that sets verificationGasLimit for a real bundler.
    console.log(
      `        verify() costs ${await verifier.verify.estimateGas(proof, publicInputs)} gas`,
    );
  });

  it("rejects the proof under a different trust anchor", async function () {
    const publicInputs = publicInputsFor({
      userOpHash,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier,
      ...identityInputs(),
    });
    publicInputs[2] = ethers.keccak256("0xdeadbeef");

    let accepted: boolean;
    try {
      accepted = await verifier.verify(proof, publicInputs);
    } catch {
      accepted = false; // some inputs make the verifier revert rather than return false
    }
    expect(accepted).to.equal(false);
  });

  it("rejects an issuer this account has never synced", async function () {
    // Validation looks the issuer up in the account's own storage and finds
    // nothing, so it fails before the verifier is even called.
    const [, beneficiary] = await ethers.getSigners();

    const stranger = await createSyntheticCredential();
    const unknownIssuer = {
      ...userOp,
      signature: encodeSignature({
        proof,
        issuerQx: stranger.issuerQx,
        issuerQy: stranger.issuerQy,
        nullifier,
        credentialExpiry,
      }),
    };

    await expect(
      entryPoint.handleOps([unknownIssuer], beneficiary.address),
    ).to.revert(ethers);
  });

  it("executes the UserOperation through the EntryPoint", async function () {
    const [, beneficiary] = await ethers.getSigners();

    expect(await ethers.provider.getCode(accountAddress)).to.equal("0x");
    expect(await ethers.provider.getBalance(recipient)).to.equal(0n);

    const receipt = await (
      await entryPoint.handleOps([userOp], beneficiary.address)
    ).wait();
    console.log(`        handleOps used ${receipt.gasUsed} gas`);

    // A reverted execution still lands in a block, so the event is what says
    // the transfer happened, and the balance is what says where it went.
    const [event] = await entryPoint.queryFilter(
      entryPoint.filters.UserOperationEvent(),
      receipt.blockNumber,
      receipt.blockNumber,
    );
    expect(event.args.success).to.equal(true);

    expect(await ethers.provider.getCode(accountAddress)).to.not.equal("0x");
    expect(await ethers.provider.getBalance(recipient)).to.equal(TRANSFER_VALUE);
    expect(await account.usedNullifiers(nullifier)).to.equal(true);
  });

  it("seeded both halves of the trust path into the account's storage", async function () {
    // The account was never told which authority to cache; it followed the
    // link the registry recorded on the issuer.
    const caIdHash = ethers.keccak256(ethers.toUtf8Bytes(CA_ID));
    const anchor = await account.cachedAnchors(caIdHash);

    expect(anchor.isSynced).to.equal(true);
    expect(anchor.isActive).to.equal(true);
    expect(anchor.qx).to.equal(credential.caQx);
    expect(anchor.qy).to.equal(credential.caQy);

    const issuer = await account.cachedIssuers(issuerCacheKey(credential));
    expect(issuer.isSynced).to.equal(true);
    expect(issuer.caIdHash).to.equal(caIdHash);
  });

  it("caches the authority the registry names, not one it is handed", async function () {
    const fresh = await ethers.deployContract("ZkEudiSmartAccount", [
      await entryPoint.getAddress(),
      await registry.getAddress(),
      await verifier.getAddress(),
    ]);

    await (
      await fresh.syncIssuer(credential.issuerQx, credential.issuerQy)
    ).wait();

    const caIdHash = ethers.keccak256(ethers.toUtf8Bytes(CA_ID));
    const issuer = await fresh.cachedIssuers(issuerCacheKey(credential));
    expect(issuer.caIdHash).to.equal(caIdHash);

    const anchor = await fresh.cachedAnchors(caIdHash);
    expect(anchor.isSynced).to.equal(true);
    expect(anchor.qx).to.equal(credential.caQx);
  });

  it("will not sync an issuer the registry never verified", async function () {
    const stranger = await createSyntheticCredential();
    await expect(
      account.syncIssuer(stranger.issuerQx, stranger.issuerQy),
    ).to.be.revertedWithCustomError(account, "IssuerNotRegistered");
  });

  it("refuses to register an issuer against the wrong authority", async function () {
    // A well-formed certificate, presented against a CA that did not sign it.
    const stranger = await createSyntheticCredential();
    await expect(
      registry.registerIssuer(derHex(stranger.certificateDer), CA_ID),
    ).to.be.revertedWithCustomError(registry, "BadSignature");
  });

  it("applies a revocation only once the anchor is re-synced", async function () {
    const caIdHash = ethers.keccak256(ethers.toUtf8Bytes(CA_ID));

    await (await registry.revokeTrustAnchor(CA_ID)).wait();

    // The registry says revoked; the account's cache has not moved. This is
    // the lag ERC-7562 forces, and why syncTrustAnchor is permissionless.
    expect((await registry.getPublicKey(CA_ID)).isActive).to.equal(false);
    expect((await account.cachedAnchors(caIdHash)).isActive).to.equal(true);

    await (await account.syncTrustAnchor(CA_ID)).wait();
    expect((await account.cachedAnchors(caIdHash)).isActive).to.equal(false);

    // Revoking the authority takes every issuer beneath it out of service.
    const issuer = await account.cachedIssuers(issuerCacheKey(credential));
    expect(issuer.isSynced).to.equal(true);
    expect((await account.cachedAnchors(issuer.caIdHash)).isActive).to.equal(
      false,
    );

    // Put it back so later tests see a working authority.
    await (
      await registry.setTrustAnchor(
        CA_ID,
        credential.caQx,
        credential.caQy,
        credential.caPem,
      )
    ).wait();
    await (await account.syncTrustAnchor(CA_ID)).wait();
  });

  it("handles both disclosure serialisations", async function () {
    // A digest commits to the issuer's exact bytes, so `", "` and `","` hash
    // differently. The EUDI issuer emits the spaced form.
    const compact = await createSyntheticCredential({ spacedDisclosures: false });

    const located = await locateIdentity({ presentation: compact.presentation });
    expect(located.spaced).to.equal(false);

    const fromIssuer = await locateIdentity({
      presentation: credential.presentation,
    });
    expect(fromIssuer.spaced).to.equal(true);
  });

  describe("who the wallet belongs to", function () {
    it("puts nothing on chain that names the holder", async function () {
      const onChain = publicInputsFor({
        userOpHash,
        issuerQx: credential.issuerQx,
        issuerQy: credential.issuerQy,
        nullifier,
        ...identityInputs(),
      });
      const packed = packIdentity(credential.administrativeNumber);

      for (const value of onChain) {
        expect(BigInt(value)).to.not.equal(packed);
      }
    });

    it("puts the same person at the same address, from a different credential", async function () {
      // A re-issued PID: new salts, new signature, same administrative number.
      const reissued = await createSyntheticCredential({
        administrativeNumber: credential.administrativeNumber,
        birthdate: credential.birthdate,
      });
      expect(reissued.presentation).to.not.equal(credential.presentation);

      const commitment = await computeIdentityCommitment({
        identityValue: reissued.administrativeNumber,
        identityJsonLength: identityDisclosureLength(reissued.presentation),
        passphrase: PASSPHRASE,
      });

      expect(commitment).to.equal(identityCommitment);
      expect(await factory.getAccountAddress(commitment)).to.equal(accountAddress);
    });

    it("puts a different person somewhere else", async function () {
      const other = await createSyntheticCredential({
        administrativeNumber: "HU-1996-0417-883",
      });
      const commitment = await computeIdentityCommitment({
        identityValue: other.administrativeNumber,
        identityJsonLength: identityDisclosureLength(other.presentation),
        passphrase: PASSPHRASE,
      });

      expect(commitment).to.not.equal(identityCommitment);
      expect(await factory.getAccountAddress(commitment)).to.not.equal(
        accountAddress,
      );
    });

    it("puts the same person somewhere else under a different passphrase", async function () {
      const commitment = await computeIdentityCommitment({
        identityValue: credential.administrativeNumber,
        identityJsonLength: identityDisclosureLength(credential.presentation),
        passphrase: "0x1234",
      });
      expect(commitment).to.not.equal(identityCommitment);
    });

    it("bound the account to the holder", async function () {
      expect(await account.identityCommitment()).to.equal(identityCommitment);
    });

    it("will not re-point an account at a different holder", async function () {
      await expect(
        account.seedIdentity(ethers.keccak256("0xbeef")),
      ).to.be.revertedWithCustomError(account, "IdentityAlreadySet");
    });
  });

  describe("credentials the circuit used to reject", function () {
    // Credential properties the holder does not control; witness generation is the check, so these sweep.

    const inputsFor = async (presented: Credential) =>
      proveParamsFor(
        userOpHash,
        await computeNullifier(IDENTITY_SECRET, userOpHash),
        presented,
      );

    it("accepts a digest at every base64 alignment", async function () {
      // The circuit compares a 45-byte window aligned down to a 3-byte group.
      // The alignment skip (0, 1 or 2) decides how the window is assembled;
      // padding before `_sd` moves every digest, so this reaches all three.
      const seen = new Set<number>();

      for (let padding = 0; padding < 3; padding++) {
        const padded = await createSyntheticCredential({ payloadPadding: padding });
        const located = await locateIdentity({
          presentation: padded.presentation,
        });
        seen.add(Number(located.windowAlign));

        await executeCircuit(await inputsFor(padded));
      }

      expect([...seen].sort(), "alignments covered").to.deep.equal([0, 1, 2]);
    });

    it("accepts a signature in the upper half of the s range", async function () {
      // JWS does not require low-s and the EUDI issuer emits whichever half it
      // lands in, but Noir's ecdsa_secp256r1 refuses the upper one.
      const highS = await createSyntheticCredential({ highS: true });
      await executeCircuit(await inputsFor(highS));
    });
  });

  describe("is the wallet that holds the credential the one presenting it?", function () {
    // Everything above holds for anyone with a copy of the credential's bytes; only
    // the wallet key bound in `cnf` can sign a KB-JWT over this operation's hash.

    /** Asserts a rejection by message: these fail in witness generation, not in a contract call. */
    const rejects = async (promise: Promise<unknown>, pattern: RegExp) => {
      try {
        await promise;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        expect(message, "rejection message").to.match(pattern);
        return;
      }
      expect.fail(`expected a rejection matching ${pattern}`);
    };

    /** No `holderKey`: the presentation is taken exactly as given, KB-JWT or not. */
    const base = async (presented: Credential, presentation: string) => ({
      ...proveParamsFor(
        userOpHash,
        await computeNullifier(IDENTITY_SECRET, userOpHash),
        presented,
        presentation,
      ),
      holderKey: undefined,
    });

    it("accepts a presentation the holder's wallet signed for this operation", async function () {
      const presented = await createSyntheticCredential();
      const presentation = attachKeyBinding({
        presentation: presented.presentation,
        holderKey: presented.holderKey.privateKey,
        nonce: userOpHash.slice(2),
      });
      await executeCircuit(await base(presented, presentation));
    });

    it("refuses a presentation with no key-binding JWT at all", async function () {
      // Refused before the circuit is reached: there is nothing to build a witness from.
      const presented = await createSyntheticCredential();
      await rejects(
        executeCircuit(await base(presented, presented.presentation)),
        /no key-binding JWT/,
      );
    });

    it("refuses a key-binding JWT signed by a different wallet", async function () {
      // Someone who obtained a copy of the credential, presenting it from their own device.
      const presented = await createSyntheticCredential();
      const thief = await createSyntheticCredential();
      const presentation = attachKeyBinding({
        presentation: presented.presentation,
        holderKey: thief.holderKey.privateKey,
        nonce: userOpHash.slice(2),
      });
      await rejects(
        executeCircuit(await base(presented, presentation)),
        /did not sign this key-binding JWT/,
      );
    });

    it("refuses a key-binding JWT bound to a different operation", async function () {
      // A genuine signature by the genuine wallet, over some other transaction.
      const presented = await createSyntheticCredential();
      const elsewhere = "0x" + "5a".repeat(32);
      const presentation = attachKeyBinding({
        presentation: presented.presentation,
        holderKey: presented.holderKey.privateKey,
        nonce: elsewhere.slice(2),
      });
      await rejects(
        executeCircuit(await base(presented, presentation)),
        /commits to nonce/,
      );
    });
  });

  describe("the baseline the benchmark measures against", function () {
    // The benchmark subtracts one architecture from another, which is only
    // meaningful if both arms prove the same statement, byte for byte.
    let direct: any;

    before(async function () {
      direct = await ethers.deployContract("ZkEudiDirectWallet", [
        await verifier.getAddress(),
        await registry.getAddress(),
        identityCommitment,
        credential.issuerQx,
        credential.issuerQy,
      ]);
      await networkHelpers.setBalance(
        await direct.getAddress(),
        ethers.parseEther("10"),
      );
    });

    it("asks the circuit exactly what the smart account asks", async function () {
      const identity = identityInputs();
      const opHash = ethers.keccak256(ethers.toUtf8Bytes("any operation"));

      const fromAccount: string[] = await referenceAccount.publicInputsFor(
        opHash,
        credential.issuerQx,
        credential.issuerQy,
        nullifier,
        identity.identityCommitment,
        identity.credentialExpiry,
      );
      const fromBaseline: string[] = await direct.publicInputsFor(
        opHash,
        nullifier,
        identity.credentialExpiry,
      );

      expect(fromBaseline.length).to.equal(PUBLIC_INPUT_COUNT);
      expect(Array.from(fromBaseline)).to.deep.equal(Array.from(fromAccount));
    });

    it("moves money on a proof, with no EntryPoint in sight", async function () {
      const [, , recipient] = await ethers.getSigners();
      const value = ethers.parseEther("1");

      const opHash: string = await direct.operationHash(
        recipient.address,
        value,
        await direct.nonce(),
      );
      const directNullifier = await computeNullifier(IDENTITY_SECRET, opHash);
      const proved = await proveIdentity(proveParamsFor(opHash, directNullifier));

      await expect(
        direct.transferWithProof(
          proved.proof,
          directNullifier,
          proved.credentialExpiry,
          recipient.address,
          value,
        ),
      ).to.changeEtherBalance(ethers, recipient, value);

      // Same replay protection as the account's; the nonce has moved on too.
      await expect(
        direct.transferWithProof(
          proved.proof,
          directNullifier,
          proved.credentialExpiry,
          recipient.address,
          value,
        ),
      ).to.be.revertedWithCustomError(direct, "NullifierUsed");
    });
  });

  describe("paying for a wallet nobody has funded", function () {
    // Gas funding would link a fresh account to whoever funded it; the paymaster removes that.

    /** A second account of the same holder, so it is genuinely never sent gas. */
    const SPONSOR_PASSPHRASE = toHex32(0xbeefn);

    /** More than one operation could cost at these limits and fees. */
    const MAX_COST = ethers.parseEther("0.2");

    let paymaster: any;
    let sponsoredCommitment: string;
    let sponsoredAddress: string;

    const paymasterAndDataFor = async (data: string) =>
      ethers.concat([
        await paymaster.getAddress(),
        ethers.zeroPadValue(ethers.toBeHex(300_000n), 16), // verification
        ethers.zeroPadValue(ethers.toBeHex(45_000n), 16), // postOp
        data,
      ]);

    const sponsoredOp = async (overrides: Record<string, unknown> = {}) => ({
      ...userOp,
      sender: sponsoredAddress,
      nonce: 0n,
      initCode: ethers.concat([
        await factory.getAddress(),
        factory.interface.encodeFunctionData("createAccount", [
          sponsoredCommitment,
          credential.issuerQx,
          credential.issuerQy,
        ]),
      ]),
      paymasterAndData: await paymasterAndDataFor(sponsoredCommitment),
      signature: "0x",
      ...overrides,
    });

    before(async function () {
      paymaster = await ethers.deployContract("ZkEudiPaymaster", [
        await entryPoint.getAddress(),
        await factory.getAddress(),
      ]);
      await (await paymaster.deposit({ value: ethers.parseEther("5") })).wait();
      await (
        await paymaster.addStake(86_400, { value: ethers.parseEther("0.1") })
      ).wait();

      sponsoredCommitment = await computeIdentityCommitment({
        identityValue: credential.administrativeNumber,
        identityJsonLength: identityDisclosureLength(credential.presentation),
        passphrase: SPONSOR_PASSPHRASE,
      });
      sponsoredAddress = await factory.getAccountAddress(sponsoredCommitment);
      expect(sponsoredAddress).to.not.equal(accountAddress);
    });

    it("sponsors nothing until someone sets a budget", async function () {
      // Storage starts at zero, and zero is the strict direction: a paymaster
      // that pays for everything the moment it is deployed is a drained one.
      const asEp = await asEntryPoint();
      await expect(
        paymaster
          .connect(asEp)
          .validatePaymasterUserOp.staticCall(
            await sponsoredOp(),
            ethers.ZeroHash,
            MAX_COST,
          ),
      ).to.be.revertedWithCustomError(paymaster, "BudgetExhausted");
    });

    it("turns away an address the factory would not derive", async function () {
      await (
        await paymaster.setBudgetPerAccount(ethers.parseEther("1"))
      ).wait();
      const asEp = await asEntryPoint();
      const [, , stranger] = await ethers.getSigners();

      await expect(
        paymaster
          .connect(asEp)
          .validatePaymasterUserOp.staticCall(
            await sponsoredOp({ sender: stranger.address }),
            ethers.ZeroHash,
            MAX_COST,
          ),
      )
        .to.be.revertedWithCustomError(paymaster, "NotAZkEudiAccount")
        .withArgs(stranger.address);
    });

    it("turns away paymaster data that is not a commitment", async function () {
      const asEp = await asEntryPoint();
      await expect(
        paymaster
          .connect(asEp)
          .validatePaymasterUserOp.staticCall(
            await sponsoredOp({
              paymasterAndData: await paymasterAndDataFor("0xdeadbeef"),
            }),
            ethers.ZeroHash,
            MAX_COST,
          ),
      )
        .to.be.revertedWithCustomError(paymaster, "MalformedPaymasterData")
        .withArgs(4);
    });

    it("pays for an account that has never been sent gas", async function () {
      expect(await ethers.provider.getBalance(sponsoredAddress)).to.equal(0n);

      const op = await sponsoredOp();
      const hash = await entryPoint.getUserOpHash(op);
      const opNullifier = await computeNullifier(IDENTITY_SECRET, hash);
      const proved = await proveIdentity(
        proveParamsFor(
          hash,
          opNullifier,
          credential,
          credential.presentation,
          SPONSOR_PASSPHRASE,
        ),
      );
      op.signature = encodeSignature({
        proof: proved.proof,
        issuerQx: credential.issuerQx,
        issuerQy: credential.issuerQy,
        nullifier: opNullifier,
        credentialExpiry: proved.credentialExpiry,
      });

      // The operation is the same transfer, so the account is given exactly
      // what it sends: money to be spent, and nothing to pay for gas with.
      await networkHelpers.setBalance(sponsoredAddress, TRANSFER_VALUE);
      const receivedBefore = await ethers.provider.getBalance(recipient);

      const [, beneficiary] = await ethers.getSigners();
      const receipt = await (
        await entryPoint.handleOps([op], beneficiary.address)
      ).wait();
      console.log(`        sponsored handleOps used ${receipt.gasUsed} gas`);

      // The transfer went through, and the account paid for none of it.
      expect(await ethers.provider.getBalance(recipient)).to.equal(
        receivedBefore + TRANSFER_VALUE,
      );
      expect(await ethers.provider.getBalance(sponsoredAddress)).to.equal(0n);
      expect(await entryPoint.balanceOf(sponsoredAddress)).to.equal(0n);
      expect(await paymaster.spent(sponsoredAddress)).to.be.greaterThan(0n);
    });

    it("stops paying once the account's budget is gone", async function () {
      const alreadySpent = await paymaster.spent(sponsoredAddress);
      await (await paymaster.setBudgetPerAccount(alreadySpent)).wait();

      const asEp = await asEntryPoint();
      await expect(
        paymaster
          .connect(asEp)
          .validatePaymasterUserOp.staticCall(
            await sponsoredOp({ nonce: 1n, initCode: "0x" }),
            ethers.ZeroHash,
            MAX_COST,
          ),
      )
        .to.be.revertedWithCustomError(paymaster, "BudgetExhausted")
        .withArgs(sponsoredAddress, alreadySpent, alreadySpent);
    });

    it("keeps no account at all when it is unmetered", async function () {
      // An empty context is what tells the EntryPoint to skip postOp, which is
      // the whole cost of the budget: no accounting, nothing to write.
      await (await paymaster.setBudgetPerAccount(ethers.MaxUint256)).wait();
      const asEp = await asEntryPoint();

      const [context, validationData] = await paymaster
        .connect(asEp)
        .validatePaymasterUserOp.staticCall(
          await sponsoredOp({ nonce: 1n, initCode: "0x" }),
          ethers.ZeroHash,
          MAX_COST,
        );

      expect(context).to.equal("0x");
      expect(validationData).to.equal(0n);
    });

    it("only lets its owner change the policy", async function () {
      const [, , stranger] = await ethers.getSigners();
      await expect(
        paymaster.connect(stranger).setBudgetPerAccount(ethers.parseEther("1")),
      ).to.be.revertedWithCustomError(paymaster, "OwnableUnauthorizedAccount");
    });
  });

  it("stops honouring the credential once it expires", async function () {
    // The credential's own `exp`, not just the certificate's window, bounds validity.
    // A fresh operation, because the first one's nullifier is spent.
    const [, beneficiary] = await ethers.getSigners();

    const later = {
      ...userOp,
      initCode: "0x", // the account exists now
      nonce: await entryPoint.getNonce(accountAddress, 0),
      signature: "0x",
    };
    const laterHash = await entryPoint.getUserOpHash(later);
    const laterNullifier = await computeNullifier(IDENTITY_SECRET, laterHash);

    const proved = await proveIdentity(proveParamsFor(laterHash, laterNullifier));

    later.signature = encodeSignature({
      proof: proved.proof,
      issuerQx: credential.issuerQx,
      issuerQy: credential.issuerQy,
      nullifier: laterNullifier,
      credentialExpiry: proved.credentialExpiry,
    });

    // Wind past the credential's own expiry and no further; the issuer's
    // certificate is still valid, so the shorter window is what binds.
    const snapshot = await ethers.provider.send("evm_snapshot", []);
    try {
      await ethers.provider.send("evm_setNextBlockTimestamp", [
        Number(proved.credentialExpiry) + 60,
      ]);

      await expect(entryPoint.handleOps([later], beneficiary.address))
        .to.be.revertedWithCustomError(entryPoint, "FailedOp")
        .withArgs(0, "AA22 expired or not due");
    } finally {
      await ethers.provider.send("evm_revert", [snapshot]);
    }
  });

  it("rejects the same proof against a different UserOperation", async function () {
    // The userOpHash limbs are public inputs and the circuit folds them into
    // the nullifier, so a proof cannot be lifted onto another operation.
    const [, beneficiary] = await ethers.getSigners();

    const replay = {
      ...userOp,
      initCode: "0x",
      nonce: await entryPoint.getNonce(accountAddress, 0),
      signature,
    };

    await expect(entryPoint.handleOps([replay], beneficiary.address)).to.revert(
      ethers,
    );
  });
});
