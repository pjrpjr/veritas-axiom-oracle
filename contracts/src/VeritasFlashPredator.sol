// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Minimal ERC-20 interface for flash-loan execution and profit sweeping.
interface IERC20 {
    function balanceOf(address account) external view returns (uint256);
    function approve(address spender, uint256 value) external returns (bool);
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
}

/// @title Morpho Blue 0-bps flash loan interface.
interface IMorpho {
    function flashLoan(address token, uint256 assets, bytes calldata data) external;
}

/// @title Morpho Blue flash loan callback interface.
interface IMorphoFlashLoanCallback {
    function onMorphoFlashLoan(uint256 assets, bytes calldata data) external;
}

/// @title Balancer V2 Vault 0-bps flash loan interface.
interface IBalancerVault {
    function flashLoan(
        address recipient,
        address[] memory tokens,
        uint256[] memory amounts,
        bytes memory userData
    ) external;
}

/// @title Balancer V2 flash loan recipient callback interface.
interface IFlashLoanRecipient {
    function receiveFlashLoan(
        address[] memory tokens,
        uint256[] memory amounts,
        uint256[] memory feeAmounts,
        bytes memory userData
    ) external;
}

/// @title Uniswap V3 Pool flash interface.
interface IUniswapV3Pool {
    function token0() external view returns (address);
    function token1() external view returns (address);
    function flash(address recipient, uint256 amount0, uint256 amount1, bytes calldata data) external;
}

/// @title Uniswap V3 flash callback interface.
interface IUniswapV3FlashCallback {
    function uniswapV3FlashCallback(uint256 fee0, uint256 fee1, bytes calldata data) external;
}

/// @title Uniswap V3 SwapRouter single-hop exact input interface.
interface ISwapRouter {
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 deadline;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }

    function exactInputSingle(ExactInputSingleParams calldata params) external payable returns (uint256 amountOut);
}

/// @title Aave V3 Pool liquidation interface.
interface IAaveV3Pool {
    function liquidationCall(
        address collateralAsset,
        address debtAsset,
        address user,
        uint256 debtToCover,
        bool receiveAToken
    ) external;
}

/// @title VeritasFlashPredator
/// @notice Production 0-bps flash-loan arbitrage and protocol-sanctioned liquidation executor.
/// @dev Supports Morpho Blue (`onMorphoFlashLoan`), Balancer V2 (`receiveFlashLoan`), and
///      Uniswap V3 (`uniswapV3FlashCallback`) flash loans with strict single-use flash-context
///      authentication, reentrancy locking, owner-only execution, and atomic profit tail-guards.
contract VeritasFlashPredator is IMorphoFlashLoanCallback, IFlashLoanRecipient, IUniswapV3FlashCallback {
    /// @notice Origin flash-loan venue for execution telemetry and context domain separation.
    enum FlashSource {
        Morpho,
        Balancer,
        UniswapV3
    }

    /// @notice Supported atomic execution step categories inside a flash-loan callback.
    enum StepKind {
        UniV3ExactInputSingle,
        AaveV3Liquidation,
        GenericRouterSwap
    }

    /// @notice Single atomic execution leg inside a flash-loan route.
    /// @param kind Swap or liquidation dispatch mode.
    /// @param target External DEX router or lending pool contract address.
    /// @param tokenIn Input ERC-20 token (or `debtAsset` for `AaveV3Liquidation`).
    /// @param tokenOut Output ERC-20 token (or `collateralAsset` for `AaveV3Liquidation`).
    /// @param fee Uniswap V3 fee tier in hundredths of a bip (e.g., 100, 500, 3000, 10000).
    /// @param amountIn Exact input amount; `0` dynamically spends the contract's full `tokenIn` balance.
    /// @param minAmountOut Minimum acceptable output token delta for slippage protection.
    /// @param sqrtPriceLimitX96 Uniswap V3 price limit (`0` disables price limit).
    /// @param borrower Underwater borrower account when `kind == StepKind.AaveV3Liquidation`.
    /// @param extraData ABI-encoded calldata when `kind == StepKind.GenericRouterSwap`.
    struct SwapStep {
        StepKind kind;
        address target;
        address tokenIn;
        address tokenOut;
        uint24 fee;
        uint256 amountIn;
        uint256 minAmountOut;
        uint160 sqrtPriceLimitX96;
        address borrower;
        bytes extraData;
    }

    /// @notice Complete multi-venue execution plan verified atomically against `minProfit`.
    struct ExecutionPlan {
        address profitToken;
        uint256 minProfit;
        uint256 deadline;
        SwapStep[] steps;
    }

    // -------------------------------------------------------------------------
    // Custom Errors
    // -------------------------------------------------------------------------

    error UnauthorizedCaller(address caller);
    error InvalidFlashLender(address caller, address expected);
    error InactiveFlashContext();
    error FlashContextNotConsumed();
    error FlashContextMismatch(bytes32 actualHash, bytes32 expectedHash);
    error ReentrancyBlocked();
    error DeadlineExpired(uint256 currentTimestamp, uint256 deadline);
    error ZeroAddress();
    error ZeroAmount();
    error ArrayLengthMismatch();
    error EmptyExecutionPlan();
    error InvalidStepTarget(address target);
    error SlippageExceeded(address tokenOut, uint256 received, uint256 minAmountOut);
    error InsufficientProfit(uint256 balanceAfter, uint256 requiredBalance);
    error InsufficientRepaymentBalance(address token, uint256 balanceAfter, uint256 requiredBalance);
    error LowLevelCallFailed(address target, bytes returnData);
    error ERC20CallFailed(address token);
    error ETHTransferFailed(address to);

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event FlashArbExecuted(
        FlashSource indexed source,
        address indexed lender,
        address indexed profitToken,
        uint256 principalBorrowed,
        uint256 netProfit
    );
    event ProfitSwept(address indexed token, address indexed to, uint256 amount);
    event ETHSwept(address indexed to, uint256 amount);

    // -------------------------------------------------------------------------
    // Storage
    // -------------------------------------------------------------------------

    address public owner;
    address public immutable morphoBlue;
    address public immutable balancerVault;

    uint256 private constant _UNLOCKED = 1;
    uint256 private constant _LOCKED = 2;
    uint256 private _reentrancyStatus;

    /// @dev Single-use hash authenticating active flash-loan callback origin and parameters.
    bytes32 private _activeFlashContext;

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyOwner() {
        if (msg.sender != owner) revert UnauthorizedCaller(msg.sender);
        _;
    }

    modifier nonReentrant() {
        if (_reentrancyStatus == _LOCKED) revert ReentrancyBlocked();
        _reentrancyStatus = _LOCKED;
        _;
        _reentrancyStatus = _UNLOCKED;
    }

    // -------------------------------------------------------------------------
    // Constructor & Admin
    // -------------------------------------------------------------------------

    /// @param _morphoBlue Address of the Morpho Blue singleton contract on the target chain.
    /// @param _balancerVault Address of the Balancer V2 Vault contract on the target chain.
    constructor(address _morphoBlue, address _balancerVault) {
        if (_morphoBlue == address(0) || _balancerVault == address(0)) revert ZeroAddress();
        owner = msg.sender;
        morphoBlue = _morphoBlue;
        balancerVault = _balancerVault;
        _reentrancyStatus = _UNLOCKED;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    /// @notice Transfer contract ownership to a new address.
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        address previous = owner;
        owner = newOwner;
        emit OwnershipTransferred(previous, newOwner);
    }

    /// @notice Sweep accumulated ERC-20 arbitrage/liquidation profits to `to`.
    /// @param token ERC-20 token address to withdraw.
    /// @param to Recipient address.
    /// @return amount Exact token balance transferred.
    function sweepProfit(address token, address to) external onlyOwner nonReentrant returns (uint256 amount) {
        if (token == address(0) || to == address(0)) revert ZeroAddress();
        amount = IERC20(token).balanceOf(address(this));
        if (amount == 0) revert ZeroAmount();
        _safeTransfer(token, to, amount);
        emit ProfitSwept(token, to, amount);
    }

    /// @notice Sweep native ETH balance to `to`.
    function sweepETH(address payable to) external onlyOwner nonReentrant returns (uint256 amount) {
        if (to == address(0)) revert ZeroAddress();
        amount = address(this).balance;
        if (amount == 0) revert ZeroAmount();
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert ETHTransferFailed(to);
        emit ETHSwept(to, amount);
    }

    receive() external payable {}

    // -------------------------------------------------------------------------
    // 1. Morpho Blue 0-bps Flash Loan Execution & Callback
    // -------------------------------------------------------------------------

    /// @notice Execute an atomic arbitrage or liquidation plan funded by a 0-bps Morpho Blue flash loan.
    /// @param token ERC-20 token to borrow from Morpho Blue.
    /// @param assets Principal amount to borrow.
    /// @param plan Multi-step swap/liquidation plan and minimum profit requirement.
    /// @return netProfit Net profit realized in `plan.profitToken`.
    function executeMorphoFlashArb(
        address token,
        uint256 assets,
        ExecutionPlan calldata plan
    ) external onlyOwner nonReentrant returns (uint256 netProfit) {
        if (token == address(0)) revert ZeroAddress();
        if (assets == 0) revert ZeroAmount();
        _validatePlan(plan);

        uint256 preLoanTokenBalance = IERC20(token).balanceOf(address(this));
        uint256 preProfitBalance = IERC20(plan.profitToken).balanceOf(address(this));

        _activeFlashContext = keccak256(abi.encode(FlashSource.Morpho, morphoBlue, token, assets));
        bytes memory callbackData = abi.encode(token, preLoanTokenBalance, preProfitBalance, plan);

        IMorpho(morphoBlue).flashLoan(token, assets, callbackData);

        if (_activeFlashContext != bytes32(0)) revert FlashContextNotConsumed();
        _safeApprove(token, morphoBlue, 0);

        uint256 postProfitBalance = IERC20(plan.profitToken).balanceOf(address(this));
        uint256 requiredPostBalance = preProfitBalance + plan.minProfit;
        if (postProfitBalance < requiredPostBalance) {
            revert InsufficientProfit(postProfitBalance, requiredPostBalance);
        }

        netProfit = postProfitBalance - preProfitBalance;
        emit FlashArbExecuted(FlashSource.Morpho, morphoBlue, plan.profitToken, assets, netProfit);
    }

    /// @notice Morpho Blue flash loan callback. Only callable by `morphoBlue` during an active loan.
    /// @param assets Principal amount lent by Morpho Blue (0-bps fee).
    /// @param data ABI-encoded `(token, preLoanTokenBalance, preProfitBalance, plan)`.
    function onMorphoFlashLoan(uint256 assets, bytes calldata data) external override {
        if (msg.sender != morphoBlue) revert InvalidFlashLender(msg.sender, morphoBlue);
        bytes32 activeCtx = _activeFlashContext;
        if (activeCtx == bytes32(0)) revert InactiveFlashContext();

        (address token, uint256 preLoanTokenBalance, uint256 preProfitBalance, ExecutionPlan memory plan) =
            abi.decode(data, (address, uint256, uint256, ExecutionPlan));

        bytes32 expectedCtx = keccak256(abi.encode(FlashSource.Morpho, msg.sender, token, assets));
        if (activeCtx != expectedCtx) revert FlashContextMismatch(activeCtx, expectedCtx);
        _activeFlashContext = bytes32(0);

        _executeSteps(plan.steps, plan.deadline);

        uint256 repayAmount = assets;
        uint256 balanceAfter = IERC20(token).balanceOf(address(this));

        if (plan.profitToken == token) {
            uint256 requiredBalance = preLoanTokenBalance + repayAmount + plan.minProfit;
            if (balanceAfter < requiredBalance) {
                revert InsufficientProfit(balanceAfter, requiredBalance);
            }
        } else {
            uint256 requiredRepayBalance = preLoanTokenBalance + repayAmount;
            if (balanceAfter < requiredRepayBalance) {
                revert InsufficientRepaymentBalance(token, balanceAfter, requiredRepayBalance);
            }
            uint256 profitBalanceAfter = IERC20(plan.profitToken).balanceOf(address(this));
            uint256 requiredProfitBalance = preProfitBalance + plan.minProfit;
            if (profitBalanceAfter < requiredProfitBalance) {
                revert InsufficientProfit(profitBalanceAfter, requiredProfitBalance);
            }
        }

        // Morpho Blue pulls repayment via transferFrom after callback returns.
        _safeApprove(token, morphoBlue, repayAmount);
    }

    // -------------------------------------------------------------------------
    // 2. Balancer V2 0-bps Flash Loan Execution & Callback
    // -------------------------------------------------------------------------

    /// @notice Execute an atomic arbitrage or liquidation plan funded by a 0-bps Balancer V2 flash loan.
    /// @param tokens Array of ERC-20 tokens to borrow from Balancer V2 Vault.
    /// @param amounts Corresponding principal amounts to borrow.
    /// @param plan Multi-step swap/liquidation plan and minimum profit requirement.
    /// @return netProfit Net profit realized in `plan.profitToken`.
    function executeBalancerFlashArb(
        address[] calldata tokens,
        uint256[] calldata amounts,
        ExecutionPlan calldata plan
    ) external onlyOwner nonReentrant returns (uint256 netProfit) {
        uint256 len = tokens.length;
        if (len == 0 || len != amounts.length) revert ArrayLengthMismatch();
        _validatePlan(plan);

        uint256[] memory preTokenBalances = new uint256[](len);
        for (uint256 i = 0; i < len; ++i) {
            if (tokens[i] == address(0)) revert ZeroAddress();
            if (amounts[i] == 0) revert ZeroAmount();
            preTokenBalances[i] = IERC20(tokens[i]).balanceOf(address(this));
        }

        uint256 preProfitBalance = IERC20(plan.profitToken).balanceOf(address(this));

        _activeFlashContext = keccak256(abi.encode(FlashSource.Balancer, balancerVault, tokens, amounts));
        bytes memory userData = abi.encode(preTokenBalances, preProfitBalance, plan);

        IBalancerVault(balancerVault).flashLoan(address(this), tokens, amounts, userData);

        if (_activeFlashContext != bytes32(0)) revert FlashContextNotConsumed();

        uint256 postProfitBalance = IERC20(plan.profitToken).balanceOf(address(this));
        uint256 requiredPostBalance = preProfitBalance + plan.minProfit;
        if (postProfitBalance < requiredPostBalance) {
            revert InsufficientProfit(postProfitBalance, requiredPostBalance);
        }

        netProfit = postProfitBalance - preProfitBalance;
        emit FlashArbExecuted(FlashSource.Balancer, balancerVault, plan.profitToken, amounts[0], netProfit);
    }

    /// @notice Balancer V2 flash loan callback. Only callable by `balancerVault` during an active loan.
    /// @param tokens Borrowed ERC-20 token addresses.
    /// @param amounts Borrowed principal amounts.
    /// @param feeAmounts Protocol flash-loan fee amounts (0 on Balancer V2).
    /// @param userData ABI-encoded `(preTokenBalances, preProfitBalance, plan)`.
    function receiveFlashLoan(
        address[] memory tokens,
        uint256[] memory amounts,
        uint256[] memory feeAmounts,
        bytes memory userData
    ) external override {
        if (msg.sender != balancerVault) revert InvalidFlashLender(msg.sender, balancerVault);
        bytes32 activeCtx = _activeFlashContext;
        if (activeCtx == bytes32(0)) revert InactiveFlashContext();
        if (tokens.length != amounts.length || tokens.length != feeAmounts.length) revert ArrayLengthMismatch();

        bytes32 expectedCtx = keccak256(abi.encode(FlashSource.Balancer, msg.sender, tokens, amounts));
        if (activeCtx != expectedCtx) revert FlashContextMismatch(activeCtx, expectedCtx);
        _activeFlashContext = bytes32(0);

        (uint256[] memory preTokenBalances, uint256 preProfitBalance, ExecutionPlan memory plan) =
            abi.decode(userData, (uint256[], uint256, ExecutionPlan));

        _executeSteps(plan.steps, plan.deadline);

        bool profitTokenChecked = false;
        for (uint256 i = 0; i < tokens.length; ++i) {
            uint256 repayAmount = amounts[i] + feeAmounts[i];
            uint256 balanceAfter = IERC20(tokens[i]).balanceOf(address(this));
            if (tokens[i] == plan.profitToken) {
                profitTokenChecked = true;
                uint256 requiredBalance = preTokenBalances[i] + repayAmount + plan.minProfit;
                if (balanceAfter < requiredBalance) {
                    revert InsufficientProfit(balanceAfter, requiredBalance);
                }
            } else {
                uint256 requiredRepayBalance = preTokenBalances[i] + repayAmount;
                if (balanceAfter < requiredRepayBalance) {
                    revert InsufficientRepaymentBalance(tokens[i], balanceAfter, requiredRepayBalance);
                }
            }
            _safeTransfer(tokens[i], balancerVault, repayAmount);
        }

        if (!profitTokenChecked) {
            uint256 profitBalanceAfter = IERC20(plan.profitToken).balanceOf(address(this));
            uint256 requiredProfitBalance = preProfitBalance + plan.minProfit;
            if (profitBalanceAfter < requiredProfitBalance) {
                revert InsufficientProfit(profitBalanceAfter, requiredProfitBalance);
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. Uniswap V3 Flash Loan Execution & Callback
    // -------------------------------------------------------------------------

    /// @notice Execute an atomic arbitrage or liquidation plan funded by a Uniswap V3 pool flash loan.
    /// @param pool Target Uniswap V3 pool address.
    /// @param amount0 Amount of `token0` to borrow.
    /// @param amount1 Amount of `token1` to borrow.
    /// @param plan Multi-step swap/liquidation plan and minimum profit requirement.
    /// @return netProfit Net profit realized in `plan.profitToken`.
    function executeUniV3FlashArb(
        address pool,
        uint256 amount0,
        uint256 amount1,
        ExecutionPlan calldata plan
    ) external onlyOwner nonReentrant returns (uint256 netProfit) {
        if (pool == address(0) || pool.code.length == 0) revert InvalidStepTarget(pool);
        if (amount0 == 0 && amount1 == 0) revert ZeroAmount();
        _validatePlan(plan);

        address token0 = IUniswapV3Pool(pool).token0();
        address token1 = IUniswapV3Pool(pool).token1();
        uint256 preBal0 = IERC20(token0).balanceOf(address(this));
        uint256 preBal1 = IERC20(token1).balanceOf(address(this));
        uint256 preProfitBalance = IERC20(plan.profitToken).balanceOf(address(this));

        _activeFlashContext = keccak256(abi.encode(FlashSource.UniswapV3, pool, token0, token1, amount0, amount1));
        bytes memory data = abi.encode(token0, token1, amount0, amount1, preBal0, preBal1, preProfitBalance, plan);

        IUniswapV3Pool(pool).flash(address(this), amount0, amount1, data);

        if (_activeFlashContext != bytes32(0)) revert FlashContextNotConsumed();

        uint256 postProfitBalance = IERC20(plan.profitToken).balanceOf(address(this));
        uint256 requiredPostBalance = preProfitBalance + plan.minProfit;
        if (postProfitBalance < requiredPostBalance) {
            revert InsufficientProfit(postProfitBalance, requiredPostBalance);
        }

        netProfit = postProfitBalance - preProfitBalance;
        emit FlashArbExecuted(
            FlashSource.UniswapV3,
            pool,
            plan.profitToken,
            amount0 > 0 ? amount0 : amount1,
            netProfit
        );
    }

    /// @notice Uniswap V3 pool flash callback. Only callable by the exact active pool.
    /// @param fee0 Required fee in `token0`.
    /// @param fee1 Required fee in `token1`.
    /// @param data ABI-encoded execution context and plan.
    function uniswapV3FlashCallback(uint256 fee0, uint256 fee1, bytes calldata data) external override {
        bytes32 activeCtx = _activeFlashContext;
        if (activeCtx == bytes32(0)) revert InactiveFlashContext();

        (
            address token0,
            address token1,
            uint256 amount0,
            uint256 amount1,
            uint256 preBal0,
            uint256 preBal1,
            uint256 preProfitBalance,
            ExecutionPlan memory plan
        ) = abi.decode(data, (address, address, uint256, uint256, uint256, uint256, uint256, ExecutionPlan));

        bytes32 expectedCtx = keccak256(
            abi.encode(FlashSource.UniswapV3, msg.sender, token0, token1, amount0, amount1)
        );
        if (activeCtx != expectedCtx) revert FlashContextMismatch(activeCtx, expectedCtx);
        _activeFlashContext = bytes32(0);

        _executeSteps(plan.steps, plan.deadline);

        bool profitTokenChecked = false;
        if (amount0 > 0 || fee0 > 0) {
            uint256 repay0 = amount0 + fee0;
            uint256 bal0 = IERC20(token0).balanceOf(address(this));
            if (token0 == plan.profitToken) {
                profitTokenChecked = true;
                uint256 req0 = preBal0 + repay0 + plan.minProfit;
                if (bal0 < req0) revert InsufficientProfit(bal0, req0);
            } else {
                uint256 min0 = preBal0 + repay0;
                if (bal0 < min0) revert InsufficientRepaymentBalance(token0, bal0, min0);
            }
            _safeTransfer(token0, msg.sender, repay0);
        }

        if (amount1 > 0 || fee1 > 0) {
            uint256 repay1 = amount1 + fee1;
            uint256 bal1 = IERC20(token1).balanceOf(address(this));
            if (token1 == plan.profitToken) {
                profitTokenChecked = true;
                uint256 req1 = preBal1 + repay1 + plan.minProfit;
                if (bal1 < req1) revert InsufficientProfit(bal1, req1);
            } else {
                uint256 min1 = preBal1 + repay1;
                if (bal1 < min1) revert InsufficientRepaymentBalance(token1, bal1, min1);
            }
            _safeTransfer(token1, msg.sender, repay1);
        }

        if (!profitTokenChecked) {
            uint256 profitBalanceAfter = IERC20(plan.profitToken).balanceOf(address(this));
            uint256 requiredProfitBalance = preProfitBalance + plan.minProfit;
            if (profitBalanceAfter < requiredProfitBalance) {
                revert InsufficientProfit(profitBalanceAfter, requiredProfitBalance);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Internal Route Dispatch & Safe ERC-20 Helpers
    // -------------------------------------------------------------------------

    function _validatePlan(ExecutionPlan calldata plan) internal view {
        if (plan.profitToken == address(0)) revert ZeroAddress();
        if (plan.steps.length == 0) revert EmptyExecutionPlan();
        if (plan.deadline != 0 && block.timestamp > plan.deadline) {
            revert DeadlineExpired(block.timestamp, plan.deadline);
        }
    }

    function _executeSteps(SwapStep[] memory steps, uint256 deadline) internal {
        if (deadline != 0 && block.timestamp > deadline) {
            revert DeadlineExpired(block.timestamp, deadline);
        }
        uint256 effectiveDeadline = deadline == 0 ? block.timestamp : deadline;

        for (uint256 i = 0; i < steps.length; ++i) {
            SwapStep memory step = steps[i];
            if (
                step.target == address(0) ||
                step.target == address(this) ||
                step.target == morphoBlue ||
                step.target == balancerVault ||
                step.target.code.length == 0
            ) {
                revert InvalidStepTarget(step.target);
            }

            uint256 effectiveAmountIn = step.amountIn;
            if (effectiveAmountIn == 0 && step.tokenIn != address(0)) {
                effectiveAmountIn = IERC20(step.tokenIn).balanceOf(address(this));
            }

            if (step.kind == StepKind.UniV3ExactInputSingle) {
                if (step.tokenIn == address(0) || step.tokenOut == address(0)) revert ZeroAddress();
                if (effectiveAmountIn == 0) revert ZeroAmount();

                _safeApprove(step.tokenIn, step.target, effectiveAmountIn);
                uint256 amountOut = ISwapRouter(step.target).exactInputSingle(
                    ISwapRouter.ExactInputSingleParams({
                        tokenIn: step.tokenIn,
                        tokenOut: step.tokenOut,
                        fee: step.fee,
                        recipient: address(this),
                        deadline: effectiveDeadline,
                        amountIn: effectiveAmountIn,
                        amountOutMinimum: step.minAmountOut,
                        sqrtPriceLimitX96: step.sqrtPriceLimitX96
                    })
                );
                if (amountOut < step.minAmountOut) {
                    revert SlippageExceeded(step.tokenOut, amountOut, step.minAmountOut);
                }
                _safeApprove(step.tokenIn, step.target, 0);
            } else if (step.kind == StepKind.AaveV3Liquidation) {
                if (step.tokenIn == address(0) || step.tokenOut == address(0) || step.borrower == address(0)) {
                    revert ZeroAddress();
                }
                if (effectiveAmountIn == 0) revert ZeroAmount();

                uint256 collateralBefore = IERC20(step.tokenOut).balanceOf(address(this));
                _safeApprove(step.tokenIn, step.target, effectiveAmountIn);
                IAaveV3Pool(step.target).liquidationCall(
                    step.tokenOut,
                    step.tokenIn,
                    step.borrower,
                    effectiveAmountIn,
                    false
                );
                _safeApprove(step.tokenIn, step.target, 0);

                if (step.minAmountOut > 0) {
                    uint256 collateralReceived = IERC20(step.tokenOut).balanceOf(address(this)) - collateralBefore;
                    if (collateralReceived < step.minAmountOut) {
                        revert SlippageExceeded(step.tokenOut, collateralReceived, step.minAmountOut);
                    }
                }
            } else {
                uint256 outBefore = step.tokenOut != address(0)
                    ? IERC20(step.tokenOut).balanceOf(address(this))
                    : 0;
                if (step.tokenIn != address(0) && effectiveAmountIn > 0) {
                    _safeApprove(step.tokenIn, step.target, effectiveAmountIn);
                }

                (bool ok, bytes memory ret) = step.target.call(step.extraData);
                if (!ok) revert LowLevelCallFailed(step.target, ret);

                if (step.tokenOut != address(0) && step.minAmountOut > 0) {
                    uint256 received = IERC20(step.tokenOut).balanceOf(address(this)) - outBefore;
                    if (received < step.minAmountOut) {
                        revert SlippageExceeded(step.tokenOut, received, step.minAmountOut);
                    }
                }
                if (step.tokenIn != address(0) && effectiveAmountIn > 0) {
                    _safeApprove(step.tokenIn, step.target, 0);
                }
            }
        }
    }

    function _safeTransfer(address token, address to, uint256 value) internal {
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(IERC20.transfer.selector, to, value));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) {
            revert ERC20CallFailed(token);
        }
    }

    function _safeApprove(address token, address spender, uint256 value) internal {
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(IERC20.approve.selector, spender, value));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) {
            // Handle non-standard ERC-20 tokens requiring zero-reset prior to non-zero approval.
            (bool ok0, bytes memory ret0) = token.call(abi.encodeWithSelector(IERC20.approve.selector, spender, 0));
            if (!ok0 || (ret0.length != 0 && !abi.decode(ret0, (bool)))) {
                revert ERC20CallFailed(token);
            }
            (bool ok1, bytes memory ret1) = token.call(abi.encodeWithSelector(IERC20.approve.selector, spender, value));
            if (!ok1 || (ret1.length != 0 && !abi.decode(ret1, (bool)))) {
                revert ERC20CallFailed(token);
            }
        }
    }
}
