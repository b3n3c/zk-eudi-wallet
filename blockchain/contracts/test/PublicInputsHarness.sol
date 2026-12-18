// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PublicInputs} from "../lib/PublicInputs.sol";

/**
 * @notice Exposes the internal PublicInputs library to the tests, without the
 *         wallets' constructor dependencies.
 */
contract PublicInputsHarness {
    function count() external pure returns (uint256) {
        return PublicInputs.COUNT;
    }

    function splitLimbs(
        bytes32 value
    ) external pure returns (bytes32 hi, bytes32 lo) {
        return PublicInputs.splitLimbs(value);
    }

    function layout(
        bytes32 opHash,
        bytes32 issuerQx,
        bytes32 issuerQy,
        bytes32 nullifier,
        bytes32 identityCommitment,
        uint48 credentialExpiry
    ) external pure returns (bytes32[] memory) {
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
}
