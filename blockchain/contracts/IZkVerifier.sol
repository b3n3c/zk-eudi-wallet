// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Interface of the Noir-generated SNARK verifier.
interface IZkVerifier {
    function verify(
        bytes calldata proof,
        bytes32[] calldata publicInputs
    ) external view returns (bool);
}
