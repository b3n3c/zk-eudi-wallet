// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@account-abstraction/contracts/core/BaseAccount.sol";
import "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {_packValidationData} from "@account-abstraction/contracts/core/Helpers.sol";

import "./TrustAnchorRegistry.sol";
import "./IZkVerifier.sol";
import {PublicInputs} from "./lib/PublicInputs.sol";

/**
 * @title ZkEudiSmartAccount
 * @notice An ERC-4337 account whose signature is a ZK proof over an EUDI PID.
 *
 * @dev ERC-7562 forbids reading another contract's storage during validation,
 *      so the account keeps its own snapshots of the registry entries it needs
 *      (`cachedAnchors`, `cachedIssuers`). The registry is only ever read
 *      outside validation, via the `sync*` functions.
 */
contract ZkEudiSmartAccount is BaseAccount {
    uint256 private constant SIG_VALIDATION_FAILED = 1;

    uint256 public constant PUBLIC_INPUT_COUNT = PublicInputs.COUNT;


    /// @notice A snapshot of a registry certification authority.
    struct CachedAnchor {
        bytes32 qx;
        bytes32 qy;
        bool isActive;
        bool isSynced;
        uint48 syncedAt;
    }

    /// @notice A snapshot of a registry issuer record.
    struct CachedIssuer {
        bytes32 caIdHash;
        // uint48 is the width ERC-4337 gives validAfter/validUntil.
        uint48 notBefore;
        uint48 notAfter;
        bool isSynced;
    }

    IEntryPoint private immutable _entryPoint;
    TrustAnchorRegistry public immutable trustRegistry;
    IZkVerifier public immutable zkVerifier;

    mapping(bytes32 => bool) public usedNullifiers;

    /// @dev keccak256(bytes(certId)) => snapshot of the registry entry.
    mapping(bytes32 => CachedAnchor) public cachedAnchors;

    /// @dev keccak256(qx, qy) => snapshot of the registry's issuer record.
    mapping(bytes32 => CachedIssuer) public cachedIssuers;

    /**
     * @notice Which person this wallet belongs to, as an opaque commitment.
     * @dev `Poseidon2(administrative number, disclosure length, passphrase)`,
     *      and also this account's CREATE2 salt. The passphrase is what keeps
     *      it non-invertible: an administrative number alone is guessable.
     */
    bytes32 public identityCommitment;

    event TrustAnchorSynced(
        bytes32 indexed certIdHash,
        bytes32 qx,
        bytes32 qy,
        bool isActive
    );

    event IssuerSynced(
        bytes32 indexed issuerKeyHash,
        bytes32 indexed caIdHash,
        uint64 notAfter
    );

    error IssuerNotRegistered(bytes32 qx, bytes32 qy);
    error IdentityAlreadySet();

    constructor(
        IEntryPoint anEntryPoint,
        address _registry,
        address _verifier
    ) {
        _entryPoint = anEntryPoint;
        trustRegistry = TrustAnchorRegistry(_registry);
        zkVerifier = IZkVerifier(_verifier);
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    /**
     * @notice Binds this account to a person, once, at deployment.
     * @dev The factory passes the same value it used as the CREATE2 salt, so
     *      the address and the commitment agree by construction.
     */
    function seedIdentity(bytes32 commitment) external {
        if (identityCommitment != bytes32(0)) revert IdentityAlreadySet();
        identityCommitment = commitment;
    }

    /**
     * @notice Copies a registry entry into this account's own storage.
     * @dev Permissionless, so anyone can refresh a revocation, which therefore lags
     *      by one sync. MUST NOT be called during validation; the factory may call
     *      it in `initCode` because it is staked (ERC-7562 STO-033).
     */
    function syncTrustAnchor(string calldata certId) external {
        _cacheAuthority(keccak256(bytes(certId)));
    }

    /**
     * @notice Copies a verified issuer, and the authority that signed it, into this account.
     * @dev The authority comes from the registry's issuer record, so a caller cannot
     *      pair an issuer with a foreign authority. MUST NOT be called during validation.
     */
    function syncIssuer(bytes32 qx, bytes32 qy) public {
        (
            bytes32 caIdHash,
            uint64 notBefore,
            uint64 notAfter,
            bool isKnown
        ) = trustRegistry.getIssuer(qx, qy);
        if (!isKnown) revert IssuerNotRegistered(qx, qy);

        bytes32 issuerKeyHash = _issuerKey(qx, qy);
        cachedIssuers[issuerKeyHash] = CachedIssuer({
            caIdHash: caIdHash,
            notBefore: uint48(notBefore),
            notAfter: uint48(notAfter),
            isSynced: true
        });
        _cacheAuthority(caIdHash);

        emit IssuerSynced(issuerKeyHash, caIdHash, notAfter);
    }

    function _cacheAuthority(bytes32 certIdHash) private {
        (bytes32 qx, bytes32 qy, bool isActive) = trustRegistry.getAuthority(
            certIdHash
        );

        cachedAnchors[certIdHash] = CachedAnchor({
            qx: qx,
            qy: qy,
            isActive: isActive,
            isSynced: true,
            syncedAt: uint48(block.timestamp)
        });

        emit TrustAnchorSynced(certIdHash, qx, qy, isActive);
    }

    function _issuerKey(bytes32 qx, bytes32 qy) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(qx, qy));
    }

    /**
     * @notice Rebuilds the circuit's public inputs from on-chain state.
     * @dev The order must match `eudi_zkp/src/main.nr` exactly.
     */
    function publicInputsFor(
        bytes32 userOpHash,
        bytes32 issuerQx,
        bytes32 issuerQy,
        bytes32 nullifier,
        bytes32 commitment,
        uint48 credentialExpiry
    ) public pure returns (bytes32[] memory publicInputs) {
        return
            PublicInputs.layout(
                userOpHash,
                issuerQx,
                issuerQy,
                nullifier,
                commitment,
                credentialExpiry
            );
    }

    /**
     * @dev Everything the proof is checked against comes from this account's
     *      own storage, never from the registry: touching it here would be an
     *      ERC-7562 violation and a bundler would drop the operation.
     */
    function _validateSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal override returns (uint256 validationData) {
        (
            bytes memory proof,
            bytes32 issuerQx,
            bytes32 issuerQy,
            bytes32 nullifier,
            uint48 credentialExpiry
        ) = abi.decode(
                userOp.signature,
                (bytes, bytes32, bytes32, bytes32, uint48)
            );

        if (usedNullifiers[nullifier]) {
            return SIG_VALIDATION_FAILED;
        }

        CachedIssuer storage issuer = cachedIssuers[_issuerKey(issuerQx, issuerQy)];
        if (!issuer.isSynced) {
            return SIG_VALIDATION_FAILED;
        }

        // Revoking a CA takes every issuer beneath it out of service.
        CachedAnchor storage authority = cachedAnchors[issuer.caIdHash];
        if (!authority.isSynced || !authority.isActive) {
            return SIG_VALIDATION_FAILED;
        }

        // ERC-4337 reads validUntil == 0 as "no expiry".
        if (credentialExpiry == 0) {
            return SIG_VALIDATION_FAILED;
        }

        bytes32[] memory publicInputs = publicInputsFor(
            userOpHash,
            issuerQx,
            issuerQy,
            nullifier,
            identityCommitment,
            credentialExpiry
        );

        // A malformed proof makes the verifier revert on its length check
        // rather than return false; that must not turn into a reverting account.
        try zkVerifier.verify(proof, publicInputs) returns (bool isValid) {
            if (!isValid) {
                return SIG_VALIDATION_FAILED;
            }
        } catch {
            return SIG_VALIDATION_FAILED;
        }

        usedNullifiers[nullifier] = true;

        // Valid only inside both windows: the issuer certificate's and the
        // credential's own `exp`. Handed to the EntryPoint as validAfter /
        // validUntil because ERC-7562 rule OP-011 bans TIMESTAMP in validation.
        uint48 validUntil = credentialExpiry < issuer.notAfter
            ? credentialExpiry
            : issuer.notAfter;

        return _packValidationData(false, validUntil, issuer.notBefore);
    }

    /// @dev BaseAccount._payPrefund forwards value to the EntryPoint.
    receive() external payable {}
}
