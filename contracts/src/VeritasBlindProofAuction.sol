// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IGroth16Verifier {
    function verifyProof(
        uint256[2] calldata _pA,
        uint256[2][2] calldata _pB,
        uint256[2] calldata _pC,
        uint256[3] calldata _pubSignals
    ) external view returns (bool);
}

interface IERC20Minimal {
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/**
 * @title VeritasBlindProofAuction
 * @notice Zero-knowledge commit-reveal blind-proof escrow and exclusivity auction.
 *
 * Provers commit a keccak256(witnessPayload || salt) hash, an RFC-3161 TSA
 * receipt hash (non-zero enforced on-chain), and a Groth16 proof attesting to
 * witness existence, domain tag, and minimum severity without disclosing the
 * witness preimage. Bidders compete in USDC escrow with pull-over-push outbid
 * refunds, gainshare settlement on valid reveal, and automatic 100% buyer
 * recovery if the seller fails to reveal before revealDeadline.
 */
contract VeritasBlindProofAuction {
    uint16 public constant MIN_GAINSHARE_BPS = 1000; // 10%
    uint16 public constant MAX_GAINSHARE_BPS = 3000; // 30%
    uint16 public constant BPS_DENOMINATOR = 10_000;

    enum CapsuleState {
        Committed,
        RevealedAndSettled,
        ExpiredRefunded,
        PubliclyReleased
    }

    struct BlindCapsule {
        address seller;
        bytes32 keccakCommitment;
        bytes32 rfc3161TsrSha256;
        uint256 zkCommitment;
        uint256 domainTag;
        uint256 minSeverity;
        uint256 reservePrice;
        uint16 gainshareBps;
        uint64 bidDeadline;
        uint64 revealDeadline;
        address highestBidder;
        uint256 highestBid;
        bytes32 revealedPayloadHash;
        CapsuleState state;
    }

    address public immutable verifier;
    address public immutable usdcToken;
    address public immutable treasury;

    uint256 public nextCapsuleId;
    mapping(uint256 => BlindCapsule) public capsules;
    mapping(address => uint256) public pendingRefunds;

    uint256 private _reentrancyLock = 1;

    error ZeroAddress();
    error ZeroKeccakCommitment();
    error ZeroRfc3161TsrHash();
    error InvalidGainshareBps(uint16 bps);
    error InvalidWindowDuration();
    error InvalidGroth16Proof();
    error CapsuleNotFound(uint256 capsuleId);
    error InvalidCapsuleState(CapsuleState current);
    error AuctionNotActive();
    error AuctionStillActive();
    error RevealWindowClosed();
    error RevealWindowNotExpired();
    error SellerCannotBid();
    error BidTooLow(uint256 bidAmount, uint256 minimumRequired);
    error OnlySeller();
    error NoWinningBid();
    error InvalidRevealPreimage();
    error PublicReleaseNotAllowed();
    error NothingToWithdraw();
    error TokenTransferFailed();
    error ReentrantCall();

    event ProofCommitted(
        uint256 indexed capsuleId,
        address indexed seller,
        bytes32 keccakCommitment,
        bytes32 rfc3161TsrSha256,
        uint256 zkCommitment,
        uint256 domainTag,
        uint256 minSeverity,
        uint256 reservePrice,
        uint16 gainshareBps,
        uint64 bidDeadline,
        uint64 revealDeadline
    );

    event ExclusiveBidPlaced(
        uint256 indexed capsuleId,
        address indexed bidder,
        uint256 bidAmount,
        address indexed previousBidder,
        uint256 previousBid
    );

    event OutbidRefundWithdrawn(address indexed bidder, uint256 amount);

    event WitnessRevealedAndSettled(
        uint256 indexed capsuleId,
        address indexed seller,
        address indexed winner,
        bytes32 revealedPayloadHash,
        uint256 sellerPayout,
        uint256 treasuryGainshare
    );

    event ExpiredRevealRefunded(
        uint256 indexed capsuleId,
        address indexed winner,
        uint256 refundedAmount
    );

    event WitnessPubliclyReleased(
        uint256 indexed capsuleId,
        address indexed releaser,
        bytes32 revealedPayloadHash
    );

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrantCall();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    constructor(address _verifier, address _usdcToken, address _treasury) {
        if (_verifier == address(0) || _usdcToken == address(0) || _treasury == address(0)) {
            revert ZeroAddress();
        }
        verifier = _verifier;
        usdcToken = _usdcToken;
        treasury = _treasury;
    }

    function commitProof(
        bytes32 keccakCommitment,
        bytes32 rfc3161TsrSha256,
        uint256 zkCommitment,
        uint256 domainTag,
        uint256 minSeverity,
        uint256 reservePrice,
        uint16 gainshareBps,
        uint64 bidWindowSec,
        uint64 revealWindowSec,
        uint256[2] calldata pA,
        uint256[2][2] calldata pB,
        uint256[2] calldata pC
    ) external returns (uint256 capsuleId) {
        if (keccakCommitment == bytes32(0)) revert ZeroKeccakCommitment();
        if (rfc3161TsrSha256 == bytes32(0)) revert ZeroRfc3161TsrHash();
        if (gainshareBps < MIN_GAINSHARE_BPS || gainshareBps > MAX_GAINSHARE_BPS) {
            revert InvalidGainshareBps(gainshareBps);
        }
        if (bidWindowSec == 0 || revealWindowSec == 0) revert InvalidWindowDuration();

        uint256[3] memory pubSignals = [zkCommitment, domainTag, minSeverity];
        bool valid = IGroth16Verifier(verifier).verifyProof(pA, pB, pC, pubSignals);
        if (!valid) revert InvalidGroth16Proof();

        uint64 bidDeadline = uint64(block.timestamp) + bidWindowSec;
        uint64 revealDeadline = bidDeadline + revealWindowSec;

        capsuleId = nextCapsuleId++;
        capsules[capsuleId] = BlindCapsule({
            seller: msg.sender,
            keccakCommitment: keccakCommitment,
            rfc3161TsrSha256: rfc3161TsrSha256,
            zkCommitment: zkCommitment,
            domainTag: domainTag,
            minSeverity: minSeverity,
            reservePrice: reservePrice,
            gainshareBps: gainshareBps,
            bidDeadline: bidDeadline,
            revealDeadline: revealDeadline,
            highestBidder: address(0),
            highestBid: 0,
            revealedPayloadHash: bytes32(0),
            state: CapsuleState.Committed
        });

        emit ProofCommitted(
            capsuleId,
            msg.sender,
            keccakCommitment,
            rfc3161TsrSha256,
            zkCommitment,
            domainTag,
            minSeverity,
            reservePrice,
            gainshareBps,
            bidDeadline,
            revealDeadline
        );
    }

    function bidExclusiveWindow(uint256 capsuleId, uint256 bidAmount) external nonReentrant {
        BlindCapsule storage cap = capsules[capsuleId];
        if (cap.seller == address(0)) revert CapsuleNotFound(capsuleId);
        if (cap.state != CapsuleState.Committed) revert InvalidCapsuleState(cap.state);
        if (block.timestamp >= cap.bidDeadline) revert AuctionNotActive();
        if (msg.sender == cap.seller) revert SellerCannotBid();

        uint256 minRequired = cap.highestBid == 0 ? cap.reservePrice : cap.highestBid + 1;
        if (bidAmount < minRequired || bidAmount == 0) {
            revert BidTooLow(bidAmount, minRequired);
        }

        _safeTransferFrom(usdcToken, msg.sender, address(this), bidAmount);

        address prevBidder = cap.highestBidder;
        uint256 prevBid = cap.highestBid;
        if (prevBidder != address(0) && prevBid > 0) {
            pendingRefunds[prevBidder] += prevBid;
        }

        cap.highestBidder = msg.sender;
        cap.highestBid = bidAmount;

        emit ExclusiveBidPlaced(capsuleId, msg.sender, bidAmount, prevBidder, prevBid);
    }

    function withdrawOutbidRefund() external nonReentrant {
        uint256 amount = pendingRefunds[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        pendingRefunds[msg.sender] = 0;

        _safeTransfer(usdcToken, msg.sender, amount);
        emit OutbidRefundWithdrawn(msg.sender, amount);
    }

    function revealAndClaim(
        uint256 capsuleId,
        bytes calldata witnessPayload,
        bytes32 salt
    ) external nonReentrant {
        BlindCapsule storage cap = capsules[capsuleId];
        if (cap.seller == address(0)) revert CapsuleNotFound(capsuleId);
        if (msg.sender != cap.seller) revert OnlySeller();
        if (cap.state != CapsuleState.Committed) revert InvalidCapsuleState(cap.state);
        if (block.timestamp < cap.bidDeadline) revert AuctionStillActive();
        if (block.timestamp > cap.revealDeadline) revert RevealWindowClosed();
        if (cap.highestBidder == address(0) || cap.highestBid == 0) revert NoWinningBid();

        bytes32 computed = keccak256(abi.encodePacked(witnessPayload, salt));
        if (computed != cap.keccakCommitment) revert InvalidRevealPreimage();

        bytes32 payloadHash = keccak256(witnessPayload);
        uint256 winningBid = cap.highestBid;
        uint256 treasuryShare = (winningBid * cap.gainshareBps) / BPS_DENOMINATOR;
        uint256 sellerShare = winningBid - treasuryShare;

        cap.revealedPayloadHash = payloadHash;
        cap.state = CapsuleState.RevealedAndSettled;

        if (sellerShare > 0) {
            _safeTransfer(usdcToken, cap.seller, sellerShare);
        }
        if (treasuryShare > 0) {
            _safeTransfer(usdcToken, treasury, treasuryShare);
        }

        emit WitnessRevealedAndSettled(
            capsuleId,
            cap.seller,
            cap.highestBidder,
            payloadHash,
            sellerShare,
            treasuryShare
        );
    }

    function refundExpiredReveal(uint256 capsuleId) external nonReentrant {
        BlindCapsule storage cap = capsules[capsuleId];
        if (cap.seller == address(0)) revert CapsuleNotFound(capsuleId);
        if (cap.state != CapsuleState.Committed) revert InvalidCapsuleState(cap.state);
        if (block.timestamp <= cap.revealDeadline) revert RevealWindowNotExpired();
        if (cap.highestBidder == address(0) || cap.highestBid == 0) revert NoWinningBid();

        address winner = cap.highestBidder;
        uint256 refundAmount = cap.highestBid;

        cap.state = CapsuleState.ExpiredRefunded;
        _safeTransfer(usdcToken, winner, refundAmount);

        emit ExpiredRevealRefunded(capsuleId, winner, refundAmount);
    }

    function publicRelease(
        uint256 capsuleId,
        bytes calldata witnessPayload,
        bytes32 salt
    ) external nonReentrant {
        BlindCapsule storage cap = capsules[capsuleId];
        if (cap.seller == address(0)) revert CapsuleNotFound(capsuleId);

        bool unbidAfterAuction = (
            cap.state == CapsuleState.Committed &&
            block.timestamp >= cap.bidDeadline &&
            cap.highestBidder == address(0)
        );
        bool postExclusivity = (
            (cap.state == CapsuleState.RevealedAndSettled || cap.state == CapsuleState.ExpiredRefunded) &&
            block.timestamp > cap.revealDeadline
        );
        if (!unbidAfterAuction && !postExclusivity) {
            revert PublicReleaseNotAllowed();
        }

        bytes32 computed = keccak256(abi.encodePacked(witnessPayload, salt));
        if (computed != cap.keccakCommitment) revert InvalidRevealPreimage();

        bytes32 payloadHash = keccak256(witnessPayload);
        cap.revealedPayloadHash = payloadHash;
        cap.state = CapsuleState.PubliclyReleased;

        emit WitnessPubliclyReleased(capsuleId, msg.sender, payloadHash);
    }

    function _safeTransfer(address token, address to, uint256 value) internal {
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, value)
        );
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) {
            revert TokenTransferFailed();
        }
    }

    function _safeTransferFrom(address token, address from, address to, uint256 value) internal {
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(IERC20Minimal.transferFrom.selector, from, to, value)
        );
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) {
            revert TokenTransferFailed();
        }
    }
}
