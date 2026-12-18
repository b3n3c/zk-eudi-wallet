// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title PublicInputs
 * @notice The public-input layout the proof commits to, shared by both wallets.
 * @dev The order is fixed by the nine `pub` parameters of `eudi_zkp/src/main.nr`.
 *      A mismatch makes verification return `false` with no other hint.
 */
library PublicInputs {
    /**
     * @notice Number of public inputs the Noir circuit exposes.
     * @dev Must equal `NUMBER_OF_PUBLIC_INPUTS - PAIRING_POINTS_SIZE` in the
     *      generated HonkVerifier; `PublicInputs.ts` asserts both.
     */
    uint256 internal constant COUNT = 9;

    /**
     * @notice Splits a `bytes32` into two 128-bit limbs, high first.
     * @dev A `bytes32` does not fit in a BN254 field element. The circuit
     *      range-checks each limb back to 16 bytes, which makes the split
     *      injective.
     */
    function splitLimbs(
        bytes32 value
    ) internal pure returns (bytes32 hi, bytes32 lo) {
        hi = bytes32(uint256(value) >> 128);
        lo = bytes32(uint256(value) & type(uint128).max);
    }

    /**
     * @notice The public inputs for one operation, in the circuit's order.
     * @param opHash What the proof is bound to: a userOpHash under ERC-4337,
     *        or the direct wallet's own operation hash.
     */
    function layout(
        bytes32 opHash,
        bytes32 issuerQx,
        bytes32 issuerQy,
        bytes32 nullifier,
        bytes32 identityCommitment,
        uint48 credentialExpiry
    ) internal pure returns (bytes32[] memory publicInputs) {
        publicInputs = new bytes32[](COUNT);
        (publicInputs[0], publicInputs[1]) = splitLimbs(opHash);
        (publicInputs[2], publicInputs[3]) = splitLimbs(issuerQx);
        (publicInputs[4], publicInputs[5]) = splitLimbs(issuerQy);
        publicInputs[6] = nullifier;
        publicInputs[7] = identityCommitment;
        publicInputs[8] = bytes32(uint256(credentialExpiry));
    }
}
