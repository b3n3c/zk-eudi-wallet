// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/utils/Create2.sol";
import "@account-abstraction/contracts/interfaces/IEntryPoint.sol";

import "./ZkEudiSmartAccount.sol";
import "./TrustAnchorRegistry.sol";
import "./IZkVerifier.sol";

/**
 * @title ZkEudiAccountFactory
 * @notice Deterministic (CREATE2) factory for ZkEudiSmartAccount.
 * @dev The salt is the identity commitment: accounts have no owner, so it is
 *      the only thing separating one user's account from another's.
 */
contract ZkEudiAccountFactory {
    IEntryPoint public immutable entryPoint;
    TrustAnchorRegistry public immutable trustRegistry;
    IZkVerifier public immutable zkVerifier;

    address public owner;

    event AccountCreated(address indexed account, bytes32 indexed salt);

    constructor(
        IEntryPoint _entryPoint,
        address _registry,
        address _verifier
    ) {
        entryPoint = _entryPoint;
        trustRegistry = TrustAnchorRegistry(_registry);
        zkVerifier = IZkVerifier(_verifier);
        owner = msg.sender;
    }

    /**
     * @notice Deploys the account for `identityCommitment`, or returns it if it
     *         exists, and seeds its copy of the issuer and authority.
     * @dev Idempotent. Reading registry storage during `initCode` requires a staked
     *      factory (ERC-7562 STO-033). A zero issuer key leaves the account unusable
     *      until someone calls `syncIssuer`.
     */
    function createAccount(
        bytes32 identityCommitment,
        bytes32 issuerQx,
        bytes32 issuerQy
    ) public returns (ZkEudiSmartAccount account) {
        bytes32 salt = identityCommitment;
        address predicted = getAccountAddress(salt);

        if (predicted.code.length > 0) {
            account = ZkEudiSmartAccount(payable(predicted));
        } else {
            account = new ZkEudiSmartAccount{salt: salt}(
                entryPoint,
                address(trustRegistry),
                address(zkVerifier)
            );
            emit AccountCreated(address(account), salt);
        }

        if (issuerQx != bytes32(0) || issuerQy != bytes32(0)) {
            account.syncIssuer(issuerQx, issuerQy);
        }

        if (account.identityCommitment() == bytes32(0)) {
            account.seedIdentity(identityCommitment);
        }
    }

    /// @notice Adds stake for this factory. Permissionless: it can only help.
    function addStake(uint32 unstakeDelaySec) external payable {
        entryPoint.addStake{value: msg.value}(unstakeDelaySec);
    }

    /// @notice Starts the unstake timer. Disables the factory for bundlers.
    function unlockStake() external {
        require(msg.sender == owner, "Not owner");
        entryPoint.unlockStake();
    }

    /// @notice Withdraws unlocked stake once the delay has elapsed.
    function withdrawStake(address payable to) external {
        require(msg.sender == owner, "Not owner");
        entryPoint.withdrawStake(to);
    }

    /**
     * @notice Counterfactual address of the account for `salt`.
     * @dev Not named `getAddress` because ethers v6 and TypeChain put a built-in
     *      `getAddress()` on every contract object, which would shadow it.
     */
    function getAccountAddress(bytes32 salt) public view returns (address) {
        return
            Create2.computeAddress(
                salt,
                keccak256(
                    abi.encodePacked(
                        type(ZkEudiSmartAccount).creationCode,
                        abi.encode(
                            entryPoint,
                            address(trustRegistry),
                            address(zkVerifier)
                        )
                    )
                )
            );
    }
}
