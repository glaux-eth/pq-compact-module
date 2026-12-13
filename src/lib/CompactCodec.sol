// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Canonical compact wire grammar and call-batch hashing for Glaux compact PQ modules.
library CompactCodec {
    bytes4 internal constant SEL_COMPACT_SPEND = bytes4(keccak256("glaux.compactSpend.v1"));
    bytes32 internal constant CALL_TYPEHASH =
        keccak256("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)");

    uint256 internal constant FALCON512_PADDED_SIG_LEN = 666;
    uint256 internal constant ERC1271_SIG_LEN = 5 + 1 + 1 + (2 * FALCON512_PADDED_SIG_LEN); // 1,339 B

    uint256 private constant CALL_OVERHEAD = 39_456;
    uint256 private constant CALL_OVERHEAD_NEW_ACCOUNT = 250_000;

    error BadEncoding();

    struct SpendHeader {
        uint40 validUntil;
        uint8 seatA;
        uint8 seatB;
        uint256 sigAOffset;
        uint256 sigBOffset;
        uint256 callsOffset;
    }

    struct CallItem {
        address to;
        uint256 value;
        uint32 minCallGas;
        uint256 dataOffset;
        uint256 dataLen;
        uint256 end;
    }

    function u8(uint256 p, uint256 limit) internal pure returns (uint8 out) {
        if (p + 1 > limit) revert BadEncoding();
        assembly ("memory-safe") {
            out := shr(248, calldataload(p))
        }
    }

    function u24(uint256 p, uint256 limit) internal pure returns (uint256 out) {
        if (p + 3 > limit) revert BadEncoding();
        assembly ("memory-safe") {
            out := shr(232, calldataload(p))
        }
    }

    function u32(uint256 p, uint256 limit) internal pure returns (uint32 out) {
        if (p + 4 > limit) revert BadEncoding();
        assembly ("memory-safe") {
            out := shr(224, calldataload(p))
        }
    }

    function u40(uint256 p, uint256 limit) internal pure returns (uint40 out) {
        if (p + 5 > limit) revert BadEncoding();
        assembly ("memory-safe") {
            out := shr(216, calldataload(p))
        }
    }

    function b20(uint256 p, uint256 limit) internal pure returns (address out) {
        if (p + 20 > limit) revert BadEncoding();
        assembly ("memory-safe") {
            out := shr(96, calldataload(p))
        }
    }

    function readUint(uint256 p, uint256 len, uint256 limit) internal pure returns (uint256 out) {
        if (len == 0) return 0;
        if (len > 32 || p + len > limit) revert BadEncoding();
        assembly ("memory-safe") {
            out := shr(mul(sub(32, len), 8), calldataload(p))
        }
    }

    function bytesAt(uint256 p, uint256 len, uint256 limit) internal pure returns (bytes calldata out) {
        if (p + len > limit) revert BadEncoding();
        assembly ("memory-safe") {
            out.offset := p
            out.length := len
        }
    }

    function parseSpendHeader(uint256 limit) internal pure returns (SpendHeader memory h) {
        return parseSpendHeader(4, limit);
    }

    function parseSpendHeader(uint256 base, uint256 limit) internal pure returns (SpendHeader memory h) {
        if (base + ERC1271_SIG_LEN >= limit) revert BadEncoding();
        h.validUntil = u40(base, limit);
        h.seatA = u8(base + 5, limit);
        h.seatB = u8(base + 6, limit);
        h.sigAOffset = base + 7;
        h.sigBOffset = h.sigAOffset + FALCON512_PADDED_SIG_LEN;
        h.callsOffset = base + ERC1271_SIG_LEN;
    }

    function parse1271Payload(bytes calldata signature)
        internal
        pure
        returns (bool ok, uint40 validUntil, uint8 seatA, uint8 seatB, bytes calldata sigA, bytes calldata sigB)
    {
        if (signature.length != ERC1271_SIG_LEN) return (false, 0, 0, 0, signature[0:0], signature[0:0]);
        uint256 base;
        assembly ("memory-safe") {
            base := signature.offset
        }
        validUntil = u40(base, base + ERC1271_SIG_LEN);
        seatA = u8(base + 5, base + ERC1271_SIG_LEN);
        seatB = u8(base + 6, base + ERC1271_SIG_LEN);
        sigA = signature[7:7 + FALCON512_PADDED_SIG_LEN];
        sigB = signature[7 + FALCON512_PADDED_SIG_LEN:ERC1271_SIG_LEN];
        ok = true;
    }

    /// @dev Mirrors GlauxCodec.readCall grammar: to[20] || valueLen[1] || value[valueLen] || minCallGas[4] || dataLen[3] || data[dataLen].
    function readCall(uint256 p, uint256 limit) internal pure returns (CallItem memory c) {
        c.to = b20(p, limit);
        p += 20;
        uint256 len = u8(p, limit);
        ++p;
        if (len > 32) revert BadEncoding();
        if (len != 0 && u8(p, limit) == 0) revert BadEncoding();
        c.value = readUint(p, len, limit);
        p += len;
        c.minCallGas = u32(p, limit);
        if (c.minCallGas == 0) revert BadEncoding();
        p += 4;
        len = u24(p, limit);
        p += 3;
        if (p + len > limit) revert BadEncoding();
        c.dataOffset = p;
        c.dataLen = len;
        c.end = p + len;
    }

    /// @dev Parses and hashes a compact call batch, requiring exact consumption up to `limit`.
    function callsHashExact(uint256 p, uint256 limit) internal pure returns (bytes32 hash) {
        uint256 count = u8(p, limit);
        ++p;
        bytes32[] memory hashes = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            CallItem memory c = readCall(p, limit);
            bytes calldata data = bytesAt(c.dataOffset, c.dataLen, limit);
            hashes[i] = keccak256(abi.encode(CALL_TYPEHASH, c.to, c.value, c.minCallGas, keccak256(data)));
            p = c.end;
        }
        if (p != limit) revert BadEncoding();
        assembly ("memory-safe") {
            hash := keccak256(add(hashes, 32), mul(count, 32))
        }
    }

    function runCalls(uint256 p) internal {
        bytes4 badState = bytes4(keccak256("BadState()"));
        uint256 limit = msg.data.length;
        uint256 count = u8(p, limit);
        ++p;
        for (uint256 i; i < count; ++i) {
            CallItem memory item = readCall(p, limit);
            p = item.end;
            address target = item.to;
            uint256 value = item.value;
            uint256 m = item.minCallGas;
            uint256 dOff = item.dataOffset;
            uint256 dLen = item.dataLen;
            assembly ("memory-safe") {
                let buf := mload(0x40)
                calldatacopy(buf, dOff, dLen)
                let b := CALL_OVERHEAD
                if value {
                    if iszero(or(balance(target), extcodesize(target))) { b := CALL_OVERHEAD_NEW_ACCOUNT }
                }
                let threshold := add(b, add(m, div(sub(m, 1), 63)))
                if lt(gas(), threshold) {
                    mstore(0, badState)
                    revert(0, 4)
                }
                if iszero(call(m, target, value, buf, dLen, 0, 0)) {
                    returndatacopy(buf, 0, returndatasize())
                    revert(buf, returndatasize())
                }
            }
        }
    }
}
