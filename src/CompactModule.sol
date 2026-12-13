// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "./interfaces/PackedUserOperation.sol";
import {ICompactVerifier} from "./verifiers/ICompactVerifier.sol";
import {CompactCodec} from "./lib/CompactCodec.sol";
import {CompactDigest} from "./lib/CompactDigest.sol";

/// @notice Post-MIGRA optional module B for padded Falcon-512 (666 B) two-seat spends & ERC-1271 validation.
contract CompactModule {
    uint256 internal constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 internal constant PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
    uint256 internal constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 internal constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;

    uint256 internal constant PQ_SCHEME_SLOT = uint256(keccak256("glaux.account.pqScheme")) - 1;
    uint256 internal constant PQ_SCHEME_HASH_SLOT = uint256(keccak256("glaux.account.pqSchemeHash")) - 1;

    uint256 internal constant NONCE_MAX = 2 ** 40 - 1;
    uint256 internal constant MODE_PQ = 1 << 56;
    uint256 internal constant LOCK = 1 << 57;
    uint256 internal constant UPGRADED = 1 << 59;
    uint256 internal constant ANCHORED = 1 << 60;

    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;

    /// @dev Maximum gas requested per seat's verifier STATICCALL, including Falcon-512 headroom.
    uint256 private constant VERIFIER_GAS = 2_000_000;
    /// @notice Maximum remaining lifetime of an ERC-1271 signature at the time it is presented.
    uint40 public constant MAX_ERC1271_VALIDITY = 7 days;

    uint8 public immutable SUITE_ID;
    bytes32 public immutable VERIFIER_CODEHASH;
    bytes32 public immutable KEYS_HASH;
    address public immutable SELF;
    address public immutable ACCOUNT;
    bytes32 public immutable ENROLLED_PQ_ROOT;
    bytes32 public immutable POLICY_HASH;
    address public immutable VERIFIER;
    uint8 public immutable SEAT_MASK;
    address private immutable KEYS_BLOB;
    uint256 private immutable KEY_LAYOUT;

    error BadState();
    error BadConfig();
    error BadAuth();
    error Expired();
    error Overflow();
    error NoModule();

    event CompactSpent(uint64 indexed nonce, bytes32 callsHash);

    /// @param domainTag Enrollment-specific message/context identifier included in the derived POLICY_HASH.
    constructor(
        address account,
        bytes32 enrolledPqRoot,
        bytes32 domainTag,
        address verifier,
        uint8 seatMask,
        bytes[4] memory keys
    ) {
        if (account == address(0) || enrolledPqRoot == bytes32(0)) revert BadConfig();
        bytes32 verifierHash = verifier.codehash;
        if (verifier.code.length == 0 || verifierHash == 0 || verifierHash == keccak256("")) revert BadConfig();
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(verifier, 0, 0, 3)
            prefix := shr(232, mload(0))
        }
        if (prefix == 0xef0100) revert BadConfig();
        if (seatMask > 0x0f || seatMask == 0 || (seatMask & (seatMask - 1)) == 0) revert BadConfig();

        (bytes memory blobData, uint256 layout) = _encodeKeys(keys, seatMask);
        KEYS_HASH = keccak256(blobData);
        VERIFIER_CODEHASH = verifierHash;
        SUITE_ID = _verifierSuite(verifier);
        SELF = address(this);
        ACCOUNT = account;
        ENROLLED_PQ_ROOT = enrolledPqRoot;
        POLICY_HASH = CompactDigest.policyHash(SUITE_ID, verifierHash, KEYS_HASH, seatMask, domainTag);
        VERIFIER = verifier;
        SEAT_MASK = seatMask;
        KEY_LAYOUT = layout;
        KEYS_BLOB = _deployBlob(blobData);
    }

    /// @dev Existing adapters without a suite getter use the original suite-1 policy.
    function _verifierSuite(address verifier) private view returns (uint8) {
        (bool ok, bytes memory result) = verifier.staticcall(abi.encodeWithSignature("SUITE_ID()"));
        if (result.length == 0) return 1;
        if (!ok || result.length != 32) revert BadConfig();
        uint256 id = abi.decode(result, (uint256));
        if (id != 1 && id != 2) revert BadConfig();
        return uint8(id);
    }

    /// @dev Blob runtime: STOP || four big-endian uint16 lengths || enrolled keys in seat order.
    /// The length table commits the seat boundaries even for variable-length verifier keys.
    function _encodeKeys(bytes[4] memory keys, uint8 seatMask)
        private
        pure
        returns (bytes memory blob, uint256 layout)
    {
        uint256 size = 9;
        bytes32[4] memory hashes;
        for (uint256 i; i < 4; ++i) {
            uint256 length = keys[i].length;
            if ((length != 0) != ((seatMask & (1 << i)) != 0)) revert BadConfig();
            if (length == 0) continue;
            size += length;
            if (size > 24_576) revert BadConfig();
            hashes[i] = keccak256(keys[i]);
            for (uint256 j; j < i; ++j) {
                if (keys[j].length != 0 && hashes[i] == hashes[j]) revert BadConfig();
            }
        }
        blob = new bytes(size);
        uint256 cursor = 9;
        for (uint256 i; i < 4; ++i) {
            bytes memory key = keys[i];
            uint256 length = key.length;
            blob[1 + 2 * i] = bytes1(uint8(length >> 8));
            blob[2 + 2 * i] = bytes1(uint8(length));
            layout |= ((cursor << 16) | length) << (32 * i);
            assembly ("memory-safe") {
                mcopy(add(add(blob, 32), cursor), add(key, 32), length)
            }
            cursor += length;
        }
    }

    receive() external payable {
        revert BadState();
    }

    /// @dev An authenticated zero-call batch consumes one spend nonce.
    fallback() external payable {
        if (msg.value != 0) revert BadState();
        if (msg.data.length < 4 || bytes4(msg.data[:4]) != CompactCodec.SEL_COMPACT_SPEND) {
            revert CompactCodec.BadEncoding();
        }
        (uint8 err, uint256 st, uint32 schemeEpoch, bytes32 modHash) = _checkScheme(true);
        if (err == 1) revert BadState();
        if (err == 2) revert BadConfig();
        if (err == 3) revert NoModule();

        CompactCodec.SpendHeader memory h = CompactCodec.parseSpendHeader(msg.data.length);
        if (h.validUntil == 0 || block.timestamp > h.validUntil) revert Expired();
        if (!_validSeatPair(h.seatA, h.seatB)) revert BadAuth();

        bytes32 callsHash = CompactCodec.callsHashExact(h.callsOffset, msg.data.length);
        if ((st & NONCE_MAX) == NONCE_MAX) revert Overflow();
        uint64 nonce = uint64(st & NONCE_MAX);
        uint256 next = st + 1;

        CompactDigest.SpendParams memory sp;
        sp.account = address(this);
        sp.pqRoot = ENROLLED_PQ_ROOT;
        sp.chainId = block.chainid;
        sp.schemeEpoch = schemeEpoch;
        sp.scheme = SELF;
        sp.schemeCodeHash = modHash;
        sp.policyHash = POLICY_HASH;
        sp.nonce = nonce;
        sp.validUntil = h.validUntil;
        sp.callsHash = callsHash;
        sp.seatA = h.seatA;
        sp.seatB = h.seatB;
        (bytes32 digestA, bytes32 digestB) = CompactDigest.compactSpendPairDigests(sp);

        bytes calldata sigA = CompactCodec.bytesAt(h.sigAOffset, CompactCodec.FALCON512_PADDED_SIG_LEN, msg.data.length);
        bytes calldata sigB = CompactCodec.bytesAt(h.sigBOffset, CompactCodec.FALCON512_PADDED_SIG_LEN, msg.data.length);

        if (!_verifySeat(digestA, h.seatA, sigA) || !_verifySeat(digestB, h.seatB, sigB)) revert BadAuth();

        _sstore(STATE_SLOT, next | LOCK);
        CompactCodec.runCalls(h.callsOffset);
        _sstore(STATE_SLOT, next);
        emit CompactSpent(nonce, callsHash);
    }

    /// @notice On UPGRADED accounts GlauxAccount routes ERC-1271 to the replacement core in MODULE_SLOT.
    /// The preserved scheme in PQ_SCHEME_SLOT receives compact spends via upgrade tag 0x01.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        (uint8 err,, uint32 schemeEpoch, bytes32 modHash) = _checkScheme(false);
        if (err != 0) return ERC1271_INVALID;

        (bool parsed, uint40 validUntil, uint8 seatA, uint8 seatB, bytes calldata sigA, bytes calldata sigB) =
            CompactCodec.parse1271Payload(signature);
        if (
            !parsed || validUntil == 0 || block.timestamp > validUntil
                || validUntil - block.timestamp > MAX_ERC1271_VALIDITY
        ) return ERC1271_INVALID;
        if (!_validSeatPair(seatA, seatB)) return ERC1271_INVALID;

        CompactDigest.MessageParams memory mp;
        mp.account = address(this);
        mp.pqRoot = ENROLLED_PQ_ROOT;
        mp.chainId = block.chainid;
        mp.schemeEpoch = schemeEpoch;
        mp.scheme = SELF;
        mp.schemeCodeHash = modHash;
        mp.policyHash = POLICY_HASH;
        mp.validUntil = validUntil;
        mp.appHash = hash;
        mp.seatA = seatA;
        mp.seatB = seatB;
        (bytes32 digestA, bytes32 digestB) = CompactDigest.compactMessagePairDigests(mp);

        if (!_verifySeat(digestA, seatA, sigA) || !_verifySeat(digestB, seatB, sigB)) return ERC1271_INVALID;
        return ERC1271_MAGIC;
    }

    function _checkScheme(bool requireUnlocked)
        private
        view
        returns (uint8 err, uint256 st, uint32 schemeEpoch, bytes32 modHash)
    {
        if (address(this) != ACCOUNT) return (1, 0, 0, bytes32(0));
        st = _sload(STATE_SLOT);
        uint256 mask = requireUnlocked ? (ANCHORED | MODE_PQ | LOCK) : (ANCHORED | MODE_PQ);
        if ((st & mask) != (ANCHORED | MODE_PQ)) return (1, st, 0, bytes32(0));
        if (bytes32(_sload(PQ_ROOT_SLOT)) != ENROLLED_PQ_ROOT) return (2, st, 0, bytes32(0));
        bool upgraded = (st & UPGRADED) != 0;
        uint256 modWord = _sload(upgraded ? PQ_SCHEME_SLOT : MODULE_SLOT);
        modHash = bytes32(_sload(upgraded ? PQ_SCHEME_HASH_SLOT : MODULE_HASH_SLOT));
        if (address(uint160(modWord)) != SELF || modHash != SELF.codehash || VERIFIER.codehash != VERIFIER_CODEHASH) {
            return (3, st, 0, bytes32(0));
        }
        schemeEpoch = uint32(modWord >> 160);
    }

    /// @notice Minimal PoC ERC-4337 refusal: always returns validation failure (1) with zero prefund.
    function validateUserOp(PackedUserOperation calldata, bytes32, uint256)
        external
        payable
        returns (uint256 validationData)
    {
        return 1;
    }

    function readEnrolledKey(uint8 seat) external view returns (bytes memory key) {
        if (seat >= 4 || ((SEAT_MASK >> seat) & 1) == 0) revert BadConfig();
        return _readKey(seat);
    }

    function _validSeatPair(uint8 seatA, uint8 seatB) private view returns (bool) {
        if (seatA >= seatB || seatB >= 4) return false;
        uint8 mask = SEAT_MASK;
        return ((mask >> seatA) & 1) != 0 && ((mask >> seatB) & 1) != 0;
    }

    function _readKey(uint8 seat) private view returns (bytes memory key) {
        uint256 entry = (KEY_LAYOUT >> (uint256(seat) * 32)) & 0xffffffff;
        uint256 off = (entry >> 16) & 0xffff;
        uint256 len = entry & 0xffff;
        key = new bytes(len);
        address blob = KEYS_BLOB;
        assembly ("memory-safe") {
            extcodecopy(blob, add(key, 32), off, len)
        }
    }

    function _verifySeat(bytes32 digest, uint8 seat, bytes calldata sig) private view returns (bool) {
        bytes memory key = _readKey(seat);
        bytes memory payload = abi.encodeCall(ICompactVerifier.verify, (digest, key, sig));
        address verifier = VERIFIER;
        bool ok;
        uint256 word;
        assembly ("memory-safe") {
            ok := staticcall(VERIFIER_GAS, verifier, add(payload, 32), mload(payload), 0, 32)
            if ok {
                if eq(returndatasize(), 32) { word := mload(0) }
                if iszero(eq(returndatasize(), 32)) { ok := 0 }
            }
        }
        return ok && word == 1;
    }

    function _sload(uint256 slot) private view returns (uint256 val) {
        assembly ("memory-safe") {
            val := sload(slot)
        }
    }

    function _sstore(uint256 slot, uint256 val) private {
        assembly ("memory-safe") {
            sstore(slot, val)
        }
    }

    function _deployBlob(bytes memory runtimeData) private returns (address deployed) {
        uint256 len = runtimeData.length;
        // 10-byte initcode: PUSH2 len, DUP1, PUSH1 0x0a, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN
        bytes memory initCode = abi.encodePacked(bytes1(0x61), uint16(len), hex"80600a3d393df3", runtimeData);
        assembly ("memory-safe") {
            deployed := create(0, add(initCode, 32), mload(initCode))
        }
        if (deployed == address(0)) revert BadConfig();
    }
}
