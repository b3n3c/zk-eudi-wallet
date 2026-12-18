// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../IZkVerifier.sol";

/**
 * @notice Stand-in for the Noir-generated HonkVerifier, for local development
 *         and tests of the ERC-4337 plumbing. NEVER deploy to a public network.
 */
contract MockZkVerifier is IZkVerifier {
    bool public shouldAccept = true;

    function setShouldAccept(bool value) external {
        shouldAccept = value;
    }

    function verify(
        bytes calldata,
        bytes32[] calldata
    ) external view override returns (bool) {
        return shouldAccept;
    }
}
