// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@account-abstraction/contracts/core/BaseAccount.sol";
import "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "@account-abstraction/contracts/core/Helpers.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";

/**
 * @notice Benchmark baseline: an ERC-4337 account owned by one P-256 key, like a
 *         passkey wallet. NEVER deploy for real use.
 * @dev Signs `sha256(userOpHash)`. `native` selects the P-256 precompile at
 *      0x100 (RIP-7212) or OpenZeppelin's Solidity implementation.
 */
contract P256Account is BaseAccount {
    IEntryPoint private immutable _entryPoint;
    bytes32 public immutable qx;
    bytes32 public immutable qy;
    bool public immutable native;

    constructor(IEntryPoint anEntryPoint, bytes32 _qx, bytes32 _qy, bool _native) {
        _entryPoint = anEntryPoint;
        qx = _qx;
        qy = _qy;
        native = _native;
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    function _validateSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal view override returns (uint256 validationData) {
        (bytes32 r, bytes32 s) = abi.decode(userOp.signature, (bytes32, bytes32));
        bytes32 digest = sha256(abi.encodePacked(userOpHash));
        bool valid = native
            ? P256.verifyNative(digest, r, s, qx, qy)
            : P256.verifySolidity(digest, r, s, qx, qy);
        return valid ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    receive() external payable {}
}
