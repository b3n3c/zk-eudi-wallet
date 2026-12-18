// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {SimpleAccountFactory} from "@account-abstraction/contracts/accounts/SimpleAccountFactory.sol";

/**
 * @dev The reference ERC-4337 account factory, compiled locally like
 *      `EntryPointLocal`; `compare.ts` prices it as the key-based baseline.
 */
contract SimpleAccountFactoryLocal is SimpleAccountFactory {
    constructor(IEntryPoint entryPoint) SimpleAccountFactory(entryPoint) {}
}
