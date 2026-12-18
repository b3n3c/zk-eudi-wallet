// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./IZkVerifier.sol";
import "./TrustAnchorRegistry.sol";
import {PublicInputs} from "./lib/PublicInputs.sol";

/**
 * @title ZkEudiDirectWallet
 * @notice The same wallet without Account Abstraction, as a benchmark baseline.
 * @dev Performs the checks of `ZkEudiSmartAccount._validateSignature` against
 *      the same verifier, without EntryPoint, bundler or prefund. The proof
 *      authorises the action; the sender pays the gas.
 */
contract ZkEudiDirectWallet {
    /// @dev Must equal the circuit's public input count. Asserted in the tests.
    uint256 public constant PUBLIC_INPUT_COUNT = PublicInputs.COUNT;

    IZkVerifier public immutable zkVerifier;

    bytes32 public immutable identityCommitment;

    /// @notice The one issuer this wallet accepts, pinned at construction.
    bytes32 public immutable issuerQx;
    bytes32 public immutable issuerQy;
    uint48 public immutable issuerNotBefore;
    uint48 public immutable issuerNotAfter;

    mapping(bytes32 => bool) public usedNullifiers;

    /// @notice Per-wallet counter, so two identical transfers differ.
    uint256 public nonce;

    error NullifierUsed(bytes32 nullifier);
    error WrongIssuer();
    error CredentialExpired(uint48 expiry);
    error IssuerCertificateNotValid();
    error ProofRejected();
    error TransferFailed();

    constructor(
        address _verifier,
        address _registry,
        bytes32 _identityCommitment,
        bytes32 _issuerQx,
        bytes32 _issuerQy
    ) {
        zkVerifier = IZkVerifier(_verifier);
        identityCommitment = _identityCommitment;
        issuerQx = _issuerQx;
        issuerQy = _issuerQy;

        TrustAnchorRegistry registry = TrustAnchorRegistry(_registry);
        (, uint64 notBefore, uint64 notAfter, bool isKnown) = registry.getIssuer(
            _issuerQx,
            _issuerQy
        );
        require(isKnown, "issuer not registered");
        issuerNotBefore = uint48(notBefore);
        issuerNotAfter = uint48(notAfter);
    }

    /**
     * @notice What the proof commits to, in place of a userOpHash.
     * @dev Binds the chain, the wallet, the call and a counter, so a proof
     *      cannot be replayed against the same recipient and amount.
     */
    function operationHash(
        address dest,
        uint256 value,
        uint256 forNonce
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encode(block.chainid, address(this), dest, value, forNonce)
            );
    }

    /// @notice Mirrors `ZkEudiSmartAccount.publicInputsFor`; the tests assert they agree.
    function publicInputsFor(
        bytes32 opHash,
        bytes32 nullifier,
        uint48 credentialExpiry
    ) public view returns (bytes32[] memory publicInputs) {
        return
            PublicInputs.layout(
                opHash,
                issuerQx,
                issuerQy,
                nullifier,
                identityCommitment,
                credentialExpiry
            );
    }

    /// @notice Sends ETH, authorised by a proof rather than by whoever paid the gas.
    function transferWithProof(
        bytes calldata proof,
        bytes32 nullifier,
        uint48 credentialExpiry,
        address dest,
        uint256 value
    ) external {
        if (usedNullifiers[nullifier]) revert NullifierUsed(nullifier);

        if (
            credentialExpiry == 0 || credentialExpiry <= block.timestamp
        ) revert CredentialExpired(credentialExpiry);
        if (
            block.timestamp < issuerNotBefore || block.timestamp > issuerNotAfter
        ) revert IssuerCertificateNotValid();

        bytes32 opHash = operationHash(dest, value, nonce);
        bytes32[] memory publicInputs = publicInputsFor(
            opHash,
            nullifier,
            credentialExpiry
        );

        // A malformed proof makes the verifier revert rather than return false.
        try zkVerifier.verify(proof, publicInputs) returns (bool isValid) {
            if (!isValid) revert ProofRejected();
        } catch {
            revert ProofRejected();
        }

        usedNullifiers[nullifier] = true;
        unchecked {
            ++nonce;
        }

        (bool ok, ) = dest.call{value: value}("");
        if (!ok) revert TransferFailed();
    }

    receive() external payable {}
}
