// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev Polynomials occupy 2048 bytes, with eight big-endian uint32 residues per word.
library Falcon512Codec {
    /// @dev The caller checked the exact length. Bit positions are relative to the 625-byte body.
    function decodePaddedSig666(uint256 sigOff, uint256 s2Ptr) internal pure returns (bool ok, uint256 normS2) {
        assembly ("memory-safe") {
            function decode(off, dst) -> valid, norm {
                if iszero(eq(byte(0, calldataload(off)), 0x39)) { leave }
                let body := add(off, 41)
                let pos := 0
                for { let end := add(dst, 2048) } lt(dst, end) { dst := add(dst, 4) } {
                    let bits := shl(and(pos, 7), calldataload(add(body, shr(3, pos))))
                    let magnitude := and(byte(0, bits), 127)
                    let negative := shr(255, bits)
                    // The first five unary bits usually contain the terminator.
                    bits := shl(8, bits)
                    let high := byte(shr(251, bits), 0x0504030302020202010101010101010100000000000000000000000000000000)
                    if eq(high, 5) {
                        for { bits := shl(5, bits) } iszero(shr(255, bits)) { bits := shl(1, bits) } {
                            high := add(high, 1)
                            if eq(high, 16) { leave }
                        }
                    }
                    magnitude := or(magnitude, shl(7, high))
                    pos := add(pos, add(9, high))
                    norm := add(norm, mul(magnitude, magnitude))
                    if negative {
                        if iszero(magnitude) { leave }
                        magnitude := sub(12289, magnitude)
                    }
                    mstore(0, magnitude)
                    mcopy(dst, 28, 4)
                }
                // All 512 coefficient lengths are bounded. Reject an overrun before
                // inspecting padding, even when adjacent ABI fields contain a terminator.
                if gt(pos, 5000) { leave }
                let tail := add(body, 625)
                let unused := sub(5000, pos)
                for {} gt(unused, 255) { unused := sub(unused, 256) } {
                    tail := sub(tail, 32)
                    if calldataload(tail) { leave }
                }
                if shl(sub(256, unused), calldataload(sub(tail, 32))) { leave }
                valid := 1
            }
            ok, normS2 := decode(sigOff, s2Ptr)
        }
    }

    function squaredNorm(uint256 cPtr, uint256 tPtr, uint256 normS2) internal pure returns (uint256 total) {
        assembly ("memory-safe") {
            total := normS2
            for { let end := add(cPtr, 2048) } lt(cPtr, end) { cPtr := add(cPtr, 32) } {
                // c + q - t lies in [1, 2q-1] per lane. Guard bits implement
                // conditional subtraction and reflection without inter-lane borrows.
                let q := 0x0000300100003001000030010000300100003001000030010000300100003001
                let flag := 0x0000800000008000000080000000800000008000000080000000800000008000
                let d := sub(add(mload(cPtr), q), mload(tPtr))
                let geQ :=
                    shr(15, and(add(d, 0x00004fff00004fff00004fff00004fff00004fff00004fff00004fff00004fff), flag))
                d := sub(d, mul(geQ, 12289))
                let upper :=
                    shr(15, and(add(d, 0x000067ff000067ff000067ff000067ff000067ff000067ff000067ff000067ff), flag))
                d := xor(d, and(mul(upper, 65535), xor(d, sub(q, d))))

                // Reverse the eight lanes. The top lane of d * reverse(d)
                // is their dot product. Every convolution term sums at most
                // eight squares of 6144, so it fits in 32 bits without a carry.
                let mask := 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff
                let rev := or(shl(32, and(d, mask)), and(shr(32, d), mask))
                mask := 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff
                rev := or(shl(64, and(rev, mask)), and(shr(64, rev), mask))
                rev := or(shl(128, rev), shr(128, rev))
                total := add(total, shr(224, mul(d, rev)))
                tPtr := add(tPtr, 32)
            }
        }
    }

    function verifyNorm(uint256 cPtr, uint256 tPtr, uint256 normS2) internal pure returns (bool) {
        return squaredNorm(cPtr, tPtr, normS2) <= 34_034_726;
    }
}
