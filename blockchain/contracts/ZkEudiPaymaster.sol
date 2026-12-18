// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@account-abstraction/contracts/core/BasePaymaster.sol";

import "./ZkEudiAccountFactory.sol";

/**
 * @title ZkEudiPaymaster
 * @notice Pays for operations from accounts this factory derived, so a holder
 *         never has to fund an address that identifies them.
 * @dev Eligibility is computed, not stored: the operation carries its identity
 *      commitment (already public input 7) in `paymasterAndData`, and the sender
 *      must be the factory's CREATE2 address for it. Staked because reading
 *      `spent` during validation is entity storage (ERC-7562 STO-031).
 */
contract ZkEudiPaymaster is BasePaymaster {
    /// @notice The factory whose accounts this paymaster will pay for.
    ZkEudiAccountFactory public immutable accountFactory;

    /**
     * @notice Lifetime gas, in wei, this paymaster will spend on one account.
     * @dev Cumulative and never reset, so raising it refills every account without
     *      a clock (validation may not read one, ERC-7562 OP-011). Zero sponsors
     *      nothing; `type(uint256).max` means unmetered, with no `postOp`.
     */
    uint256 public budgetPerAccount;

    /// @notice Gas paid for each account so far, in wei.
    mapping(address => uint256) public spent;

    event BudgetPerAccountSet(uint256 wei_);
    event GasSponsored(address indexed account, uint256 costWei, uint256 totalWei);

    error MalformedPaymasterData(uint256 length);
    error NotAZkEudiAccount(address sender);
    error BudgetExhausted(address account, uint256 alreadySpent, uint256 budget);

    constructor(
        IEntryPoint _entryPoint,
        ZkEudiAccountFactory _factory
    ) BasePaymaster(_entryPoint) {
        accountFactory = _factory;
    }

    /// @notice Sets the lifetime per-account budget. Raising it refills everyone.
    function setBudgetPerAccount(uint256 wei_) external onlyOwner {
        budgetPerAccount = wei_;
        emit BudgetPerAccountSet(wei_);
    }

    /// @notice What this paymaster would still pay for `account`.
    function remainingFor(address account) external view returns (uint256) {
        uint256 budget = budgetPerAccount;
        uint256 used = spent[account];
        return used >= budget ? 0 : budget - used;
    }

    /**
     * @dev Reads at most one storage slot. `maxCost` is the worst case, so the
     *      budget check is conservative; `postOp` books the real cost.
     */
    function _validatePaymasterUserOp(
        PackedUserOperation calldata userOp,
        bytes32,
        uint256 maxCost
    ) internal override returns (bytes memory context, uint256 validationData) {
        bytes calldata data = userOp.paymasterAndData[PAYMASTER_DATA_OFFSET:];
        if (data.length != 32) revert MalformedPaymasterData(data.length);

        // Only an address the factory would derive for this commitment. The
        // account need not exist yet: CREATE2 fixes where its initCode lands.
        if (accountFactory.getAccountAddress(bytes32(data)) != userOp.sender) {
            revert NotAZkEudiAccount(userOp.sender);
        }

        uint256 budget = budgetPerAccount;
        // An empty context tells the EntryPoint to skip postOp entirely.
        if (budget == type(uint256).max) return ("", 0);

        uint256 used = spent[userOp.sender];
        if (used + maxCost > budget) {
            revert BudgetExhausted(userOp.sender, used, budget);
        }

        return (abi.encodePacked(userOp.sender), 0);
    }

    /**
     * @dev Charged even if the operation reverted; otherwise failing operations
     *      would drain the deposit for free.
     */
    function _postOp(
        PostOpMode,
        bytes calldata context,
        uint256 actualGasCost,
        uint256
    ) internal override {
        address account = address(bytes20(context));
        uint256 total = spent[account] + actualGasCost;
        spent[account] = total;
        emit GasSponsored(account, actualGasCost, total);
    }
}
