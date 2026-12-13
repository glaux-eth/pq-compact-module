// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {CompactKeyRegistry} from "./CompactKeyRegistry.sol";
import {CompactCodec} from "./lib/CompactCodec.sol";
import {CompactDigest} from "./lib/CompactDigest.sol";
import {ICompactVerifier} from "./verifiers/ICompactVerifier.sol";
import {PackedUserOperation} from "./interfaces/PackedUserOperation.sol";

/// @notice Delegatecall module for accounts with a core-committed two-seat Falcon policy.
contract CompactModuleV2 {
    uint256 internal constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 internal constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 internal constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;
    uint256 internal constant PQ_SCHEME_SLOT = uint256(keccak256("glaux.account.pqScheme")) - 1;
    uint256 internal constant PQ_SCHEME_HASH_SLOT = uint256(keccak256("glaux.account.pqSchemeHash")) - 1;
    uint256 internal constant PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
    uint256 internal constant PUBLISHED_SLOT = uint256(keccak256("glaux.account.published")) - 1;
    uint256 internal constant INIT_POLICY_SLOT = uint256(keccak256("glaux.account.initPolicy")) - 1;

    uint256 private constant MODE_PQ = 1 << 56;
    uint256 private constant LOCK = 1 << 57;
    uint256 private constant UPGRADED = 1 << 59;
    uint256 private constant ANCHORED = 1 << 60;
    bytes4 internal constant SEL_ENROLL_AND_SPEND = bytes4(keccak256("glaux.enrollAndSpend.v2"));
    bytes4 internal constant SEL_COMPACT_EXEC4337 = bytes4(keccak256("glaux.compactExec4337.v1"));
    address public constant ENTRYPOINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;

    bytes32 private constant SHAKE_HASH = 0xb331b9f8c0b8e5a98f009e9310b4b698b751e13adc358c03dc9d1dd50d6bf2d6;
    bytes32 private constant KECCAK_HASH = 0x22ddfdd076bdecfd8d811368405c0b3d8d53cf5d346de3fb3889fee36d8ceafb;
    bytes32 private constant POLICY_TYPE = keccak256(
        "GlauxCompactPolicyV2(address verifier,bytes32 verifierCodeHash,uint8 suiteId,bytes32 keysHash,uint32 verifierGas,uint40 validAfter,uint40 validUntil,bytes32 domainTag)"
    );
    bytes32 private constant OP_TYPE = keccak256(
        "GlauxCompactUserOpV1(bytes32 pqRoot,uint256 chainId,uint32 schemeEpoch,address scheme,bytes32 schemeCodeHash,bytes32 policyHash,bytes32 userOpHash,uint40 validUntil,uint8 seatA,uint8 seatB,uint8 voterIndex)"
    );
    CompactKeyRegistry public immutable REGISTRY;
    bytes32 public immutable REGISTRY_CODEHASH;
    address public immutable SELF;

    // Five storage words. validUntil is inclusive. Zero validAfter starts immediately.
    struct Policy {
        address verifier;
        uint8 suiteId;
        uint32 verifierGas;
        uint40 validAfter;
        uint40 validUntil;
        bytes32 verifierCodeHash;
        bytes32 keysHash;
        bytes32 domainTag;
    }

    struct Scheme {
        uint256 state;
        uint32 epoch;
        bytes32 root;
        bytes32 codeHash;
        bytes32 commitment;
    }

    struct Keys {
        address pointer;
        uint72 header;
    }

    struct OpVote {
        bytes32 root;
        uint256 chainId;
        uint32 epoch;
        address scheme;
        bytes32 schemeHash;
        bytes32 commitment;
        bytes32 opHash;
        uint40 until;
        uint8 seatA;
        uint8 seatB;
        uint8 voter;
    }

    error BadState();
    error BadPolicy();
    error AlreadyEnrolled();
    error BadSignature();
    error OutOfVerifierGas();
    event CompactSpent(uint64 indexed nonce, bytes32 callsHash);

    constructor(address registry) {
        if (registry.codehash != keccak256(type(CompactKeyRegistry).runtimeCode)) revert BadPolicy();
        REGISTRY = CompactKeyRegistry(registry);
        REGISTRY_CODEHASH = registry.codehash;
        SELF = address(this);
    }

    function _read(uint256 slot) private view returns (bytes32 word) {
        assembly ("memory-safe") { word := sload(slot) }
    }

    function _state(uint256 state) private {
        uint256 slot = STATE_SLOT;
        assembly ("memory-safe") { sstore(slot, state) }
    }

    function _checkScheme(bool unlocked) private view returns (Scheme memory s) {
        s.state = uint256(_read(STATE_SLOT));
        bool upgraded = s.state & UPGRADED != 0;
        uint256 route = uint256(_read(upgraded ? PQ_SCHEME_SLOT : MODULE_SLOT));
        s.epoch = uint32(route >> 160);
        s.codeHash = _read(upgraded ? PQ_SCHEME_HASH_SLOT : MODULE_HASH_SLOT);
        s.root = _read(PQ_ROOT_SLOT);
        s.commitment = _read(INIT_POLICY_SLOT);
        if (
            address(this) == SELF || s.state & (ANCHORED | MODE_PQ) != (ANCHORED | MODE_PQ)
                || (unlocked && s.state & LOCK != 0) || s.root == 0 || route >> 192 != 0 || s.epoch == 0
                || address(uint160(route)) != SELF || s.codeHash != SELF.codehash
                || address(REGISTRY).codehash != REGISTRY_CODEHASH
        ) {
            s.commitment = 0;
        }
    }

    function _record(Scheme memory s) private pure returns (Policy storage p) {
        bytes32 slot = keccak256(abi.encode("glaux.compact.policy.v2", s.state & MODE_PQ != 0, s.epoch, s.commitment));
        assembly ("memory-safe") { p.slot := slot }
    }

    function _computePolicyHash(Policy memory p) private pure returns (bytes32) {
        return keccak256(
            abi.encode(
                POLICY_TYPE,
                p.verifier,
                p.verifierCodeHash,
                p.suiteId,
                p.keysHash,
                p.verifierGas,
                p.validAfter,
                p.validUntil,
                p.domainTag
            )
        );
    }

    function _validPolicy(Policy memory p) private view returns (bool) {
        if (
            p.validUntil == 0 || p.validAfter > p.validUntil || p.verifierGas > 3_500_000
                || p.verifier.codehash != p.verifierCodeHash
        ) return false;
        if (p.suiteId == 1) return p.verifierCodeHash == SHAKE_HASH && p.verifierGas >= 1_920_000;
        return p.suiteId == 2 && p.verifierCodeHash == KECCAK_HASH && p.verifierGas >= 800_000;
    }

    function _load(Scheme memory s) private view returns (Policy memory p, Keys memory keys) {
        if (s.commitment == 0) return (p, keys);
        p = _record(s);
        if (_computePolicyHash(p) != s.commitment || !_validPolicy(p)) return (p, keys);
        address ptr = REGISTRY.pointerOf(p.keysHash);
        if (ptr.codehash != p.keysHash || ptr.code.length < 9) return (p, keys);
        uint72 header;
        assembly ("memory-safe") {
            extcodecopy(ptr, 0, 0, 9)
            header := shr(184, mload(0))
        }
        keys = Keys(ptr, header);
    }

    /// @notice Anyone may materialize exactly the policy authorized by the account core.
    /// @dev The packed birth call prefixes abi.encode(candidate, blob) with its uint16 byte length.
    /// Empty sentinel votes have no time limit. All other spends use the inclusive policy window.
    function enrollPolicy(Policy calldata candidate, bytes calldata blob) external {
        _enroll(_checkScheme(false), candidate, blob);
    }

    function _enroll(Scheme memory s, Policy memory p, bytes memory blob) private {
        if (
            s.commitment == 0 || _computePolicyHash(p) != s.commitment || !_validPolicy(p)
                || keccak256(blob) != p.keysHash
        ) revert BadPolicy();
        Policy storage stored = _record(s);
        if (_computePolicyHash(stored) == s.commitment && REGISTRY.pointerOf(p.keysHash).codehash == p.keysHash) {
            revert AlreadyEnrolled();
        }
        (bytes32 hash, address ptr) = REGISTRY.publish(blob);
        if (hash != p.keysHash || ptr.codehash != hash) revert BadPolicy();
        stored.verifier = p.verifier;
        stored.suiteId = p.suiteId;
        stored.verifierGas = p.verifierGas;
        stored.validAfter = p.validAfter;
        stored.validUntil = p.validUntil;
        stored.verifierCodeHash = p.verifierCodeHash;
        stored.keysHash = p.keysHash;
        stored.domainTag = p.domainTag;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        Scheme memory s = _checkScheme(true);
        if (s.commitment == 0) revert BadState();
        if (msg.sig == SEL_COMPACT_EXEC4337) {
            if (msg.sender != ENTRYPOINT) revert BadState();
            _executeOp(s, data);
            return "";
        }
        if (msg.sig == CompactCodec.SEL_COMPACT_SPEND) {
            _spend(s, 4);
            return "";
        }
        if (msg.sig != SEL_ENROLL_AND_SPEND || s.epoch != 1 || s.state & UPGRADED != 0 || data.length < 6) {
            revert BadState();
        }
        uint256 end = 6 + uint256(uint16(bytes2(data[4:6])));
        bytes calldata enrollment = data[6:end];
        (Policy memory p, bytes memory blob) = abi.decode(enrollment, (Policy, bytes));
        if (keccak256(enrollment) != keccak256(abi.encode(p, blob))) revert BadPolicy();
        _enroll(s, p, blob);
        _spend(s, end);
        return abi.encode(address(this));
    }

    function _length(Keys memory keys, uint8 seat) private pure returns (uint16) {
        return uint16(keys.header >> ((3 - seat) * 16));
    }

    function _pair(Keys memory keys, uint8 a, uint8 b) private pure returns (bool) {
        return keys.pointer != address(0) && a < b && b < 4 && _length(keys, a) != 0 && _length(keys, b) != 0;
    }

    function _verifySeat(Policy memory p, Keys memory keys, uint8 seat, bytes32 digest, bytes calldata sig)
        private
        view
        returns (bool)
    {
        uint256 off = 9;
        for (uint8 i; i < seat; ++i) {
            off += _length(keys, i);
        }
        bytes memory key = new bytes(_length(keys, seat));
        address ptr = keys.pointer;
        assembly ("memory-safe") { extcodecopy(ptr, add(key, 32), off, mload(key)) }
        bytes memory payload = abi.encodeCall(ICompactVerifier.verify, (digest, key, sig));
        address verifier = p.verifier;
        uint256 budget = p.verifierGas;
        bool valid;
        bool starved;
        assembly ("memory-safe") {
            let ok := staticcall(budget, verifier, add(payload, 32), mload(payload), 0, 32)
            valid := and(ok, and(eq(returndatasize(), 32), eq(mload(0), 1)))
            // Both pinned verifiers return false for malformed keys and signatures.
            starved := and(iszero(ok), iszero(returndatasize()))
        }
        if (starved) revert OutOfVerifierGas();
        return valid;
    }

    function _verifyPair(Policy memory p, Keys memory keys, bytes calldata signature, bytes32 a, bytes32 b)
        private
        view
        returns (bool)
    {
        bool okA = _verifySeat(p, keys, uint8(signature[5]), a, signature[7:673]);
        bool okB = _verifySeat(p, keys, uint8(signature[6]), b, signature[673:1339]);
        return okA && okB;
    }

    function _spend(Scheme memory s, uint256 base) private {
        (Policy memory p, Keys memory keys) = _load(s);
        CompactCodec.SpendHeader memory h = CompactCodec.parseSpendHeader(base, msg.data.length);
        if (!_pair(keys, h.seatA, h.seatB) || uint40(s.state) == type(uint40).max) revert BadState();
        if (h.validUntil == type(uint40).max) {
            // This permanently valid empty vote is also the counterfactual enrollment authorization.
            if (msg.data[h.callsOffset] != 0) revert BadState();
        } else if (
            h.validUntil == 0 || block.timestamp > h.validUntil || block.timestamp > p.validUntil
                || block.timestamp < p.validAfter
        ) {
            revert BadState();
        }
        bytes32 callsHash = CompactCodec.callsHashExact(h.callsOffset, msg.data.length);
        CompactDigest.SpendParams memory vote = CompactDigest.SpendParams(
            address(this),
            s.root,
            block.chainid,
            s.epoch,
            SELF,
            s.codeHash,
            s.commitment,
            uint40(s.state),
            h.validUntil,
            callsHash,
            h.seatA,
            h.seatB
        );
        (bytes32 a, bytes32 b) = CompactDigest.compactSpendPairDigests(vote);
        if (!_verifyPair(p, keys, msg.data[base:h.callsOffset], a, b)) revert BadSignature();
        _state((s.state + 1) | LOCK);
        CompactCodec.runCalls(h.callsOffset);
        _state(s.state + 1);
        emit CompactSpent(uint40(s.state), callsHash);
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        Scheme memory s = _checkScheme(false);
        (Policy memory p, Keys memory keys) = _load(s);
        if (signature.length != CompactCodec.ERC1271_SIG_LEN) return 0xffffffff;
        uint40 until = uint40(bytes5(signature[:5]));
        uint8 seatA = uint8(signature[5]);
        uint8 seatB = uint8(signature[6]);
        if (
            !_pair(keys, seatA, seatB) || until == 0 || until < block.timestamp || until > block.timestamp + 30 days
                || block.timestamp < p.validAfter || block.timestamp > p.validUntil
        ) return 0xffffffff;
        CompactDigest.MessageParams memory vote = CompactDigest.MessageParams(
            address(this), s.root, block.chainid, s.epoch, SELF, s.codeHash, s.commitment, until, hash, seatA, seatB
        );
        (bytes32 a, bytes32 b) = CompactDigest.compactMessagePairDigests(vote);
        return _verifyPair(p, keys, signature, a, b) ? this.isValidSignature.selector : bytes4(0xffffffff);
    }

    /// @dev Execution calldata is the packed selector, a 32-byte ticket, and the canonical batch.
    /// The ticket is keccak256(abi.encode(_context(s), op.nonce)). The EntryPoint subsequently
    /// authenticates the calldata via opHash. Execution finds the ticket by calldata hash
    /// and checks the seal against the current context and the stored opHash.
    function validateUserOp(PackedUserOperation calldata op, bytes32 opHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        if (msg.sender != ENTRYPOINT) revert BadState();
        validationData = _validateOp(op, opHash);
        if (missingAccountFunds != 0) {
            address ep = ENTRYPOINT;
            assembly ("memory-safe") { pop(call(gas(), ep, missingAccountFunds, 0, 0, 0, 0)) }
        }
    }

    function _context(Scheme memory s) private view returns (bytes32) {
        return keccak256(abi.encode(address(this), block.chainid, SELF, s.codeHash, s.epoch, s.root, s.commitment));
    }

    function _validBatch(bytes calldata batch) private pure returns (bool) {
        if (batch.length == 0) return false;
        uint256 cursor = 1;
        for (uint256 i; i < uint8(batch[0]); ++i) {
            if (cursor + 21 > batch.length) return false;
            uint256 length = uint8(batch[cursor + 20]);
            cursor += 21;
            if (length > 32 || cursor + length + 7 > batch.length || (length != 0 && batch[cursor] == 0)) return false;
            cursor += length;
            if (bytes4(batch[cursor:cursor + 4]) == 0) return false;
            cursor += 7 + uint256(uint24(bytes3(batch[cursor + 4:cursor + 7])));
        }
        return cursor == batch.length;
    }

    function _validateOp(PackedUserOperation calldata op, bytes32 opHash) private returns (uint256) {
        Scheme memory s = _checkScheme(true);
        (Policy memory p, Keys memory keys) = _load(s);
        bytes calldata data = op.callData;
        if (
            op.sender != address(this) || keys.pointer == address(0) || data.length < 37
                || bytes4(data[:4]) != SEL_COMPACT_EXEC4337 || !_validBatch(data[36:])
                || op.signature.length != CompactCodec.ERC1271_SIG_LEN
        ) return 1;
        // A nonce-specific ticket allows multiple identical batches in one handleOps call.
        bytes32 context = _context(s);
        if (bytes32(data[4:36]) != keccak256(abi.encode(context, op.nonce))) return 1;
        uint40 until = uint40(bytes5(op.signature[:5]));
        if (until == 0 || until < p.validAfter || !_authenticateOp(s, p, keys, opHash, op.signature)) return 1;
        bytes32 slot = _ticket(data);
        bytes32 seal = keccak256(abi.encode(context, opHash));
        assembly ("memory-safe") {
            tstore(slot, opHash)
            tstore(add(slot, 1), seal)
        }
        if (until > p.validUntil) until = p.validUntil;
        return uint256(until) << 160 | uint256(p.validAfter) << 208;
    }

    function _authenticateOp(Scheme memory s, Policy memory p, Keys memory keys, bytes32 opHash, bytes calldata sig)
        private
        view
        returns (bool)
    {
        uint8 a = uint8(sig[5]);
        uint8 b = uint8(sig[6]);
        if (!_pair(keys, a, b)) return false;
        OpVote memory vote = OpVote(
            s.root, block.chainid, s.epoch, SELF, s.codeHash, s.commitment, opHash, uint40(bytes5(sig[:5])), a, b, a
        );
        bytes32 first = CompactDigest.wrapFor(address(this), keccak256(abi.encode(OP_TYPE, vote)));
        vote.voter = b;
        bytes32 second = CompactDigest.wrapFor(address(this), keccak256(abi.encode(OP_TYPE, vote)));
        return _verifyPair(p, keys, sig, first, second);
    }

    function _ticket(bytes calldata data) private pure returns (bytes32) {
        return keccak256(abi.encode("glaux.compact.execution.v2", keccak256(data)));
    }

    function _executeOp(Scheme memory s, bytes calldata data) private {
        (, Keys memory keys) = _load(s);
        if (keys.pointer == address(0)) revert BadPolicy();
        bytes32 slot = _ticket(data);
        bytes32 opHash;
        bytes32 seal;
        assembly ("memory-safe") {
            opHash := tload(slot)
            seal := tload(add(slot, 1))
        }
        if (seal == 0 || seal != keccak256(abi.encode(_context(s), opHash))) revert BadState();
        assembly ("memory-safe") {
            tstore(slot, 0)
            tstore(add(slot, 1), 0)
        }
        _state(s.state | LOCK);
        CompactCodec.runCalls(36);
        _state(s.state);
    }
}
