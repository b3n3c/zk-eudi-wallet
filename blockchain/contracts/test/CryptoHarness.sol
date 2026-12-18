// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Sha512} from "../lib/Sha512.sol";
import {X509} from "../lib/X509.sol";

/// @dev Test-only. Exposes the internal libraries so tests can call them directly.
contract CryptoHarness {
    function sha384(bytes calldata data) external pure returns (bytes memory) {
        return Sha512.sha384(data);
    }

    function sha512(bytes calldata data) external pure returns (bytes memory) {
        return Sha512.sha512(data);
    }

    /// @dev Non-view so the runner can measure gas with a real transaction.
    function sha384Gas(bytes calldata data) external returns (bytes32) {
        return Sha512.sha384Truncated(data);
    }

    function parse(
        bytes calldata der
    ) external pure returns (X509.Certificate memory) {
        return X509.parse(der);
    }

    function verifyChain(
        bytes calldata der,
        bytes32 caQx,
        bytes32 caQy
    ) external view returns (X509.Certificate memory) {
        return X509.verifySignedBy(der, caQx, caQy);
    }
}
