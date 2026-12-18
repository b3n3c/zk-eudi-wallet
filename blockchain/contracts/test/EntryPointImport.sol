// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {EntryPoint} from "@account-abstraction/contracts/core/EntryPoint.sol";

/**
 * @dev Local copy of the canonical ERC-4337 EntryPoint for the in-process chain;
 *      Hardhat emits no artifacts for contracts inside an npm package.
 */
contract EntryPointLocal is EntryPoint {}
