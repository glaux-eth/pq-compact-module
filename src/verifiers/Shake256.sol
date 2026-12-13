// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice SHAKE256 hash-to-point for Round-3 Falcon-512.
library Shake256 {
    // FIPS 202 Keccak-f[1600] iota constants, one big-endian uint64 per round.
    bytes private constant ROUND_CONSTANTS = hex"00000000000000010000000000008082800000000000808a8000000080008000"
        hex"000000000000808b000000008000000180000000800080818000000000008009"
        hex"000000000000008a00000000000000880000000080008009000000008000000a"
        hex"000000008000808b800000000000008b80000000000080898000000000008003"
        hex"80000000000080028000000000000080000000000000800a800000008000000a"
        hex"8000000080008081800000000000808000000000800000018000000080008008";

    /// @dev The caller supplies 25 words containing unsigned 64-bit lanes in x + 5*y order.
    function keccakF1600(uint256 statePtr) internal pure {
        bytes memory constants = ROUND_CONSTANTS;
        assembly ("memory-safe") {
            function rotateOne(v) -> r {
                r := or(and(shl(1, v), 0xffffffffffffffff), shr(63, v))
            }
            function parity(col) -> c {
                c := xor(xor(mload(col), mload(add(col, 160))), xor(mload(add(col, 320)), mload(add(col, 480))))
                c := xor(c, mload(add(col, 640)))
            }
            function thetaRhoPi(a) {
                let d0, d1, d2, d3, d4
                {
                    let c0 := parity(a)
                    let c1 := parity(add(a, 32))
                    let c2 := parity(add(a, 64))
                    let c3 := parity(add(a, 96))
                    let c4 := parity(add(a, 128))
                    d0 := xor(c4, rotateOne(c1))
                    d1 := xor(c0, rotateOne(c2))
                    d2 := xor(c1, rotateOne(c3))
                    d3 := xor(c2, rotateOne(c4))
                    d4 := xor(c3, rotateOne(c0))
                }
                // Pi fixes (0,0). Its remaining 24 destinations form one cycle.
                // Visit the cycle backwards so only the initial source needs saving.
                mstore(a, xor(mload(a), d0))
                // Multiplying a uint64 lane by 2^64+1 duplicates it. Each constant
                // shift then selects its rotated 64 bits with no variable shifts.
                let repeat64 := 0x10000000000000001
                let mask64 := 0xffffffffffffffff
                let saved := mload(add(a, 32))
                let lane
                lane := xor(mload(add(a, 192)), d1)
                mstore(add(a, 32), and(shr(20, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 288)), d4)
                mstore(add(a, 192), and(shr(44, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 704)), d2)
                mstore(add(a, 288), and(shr(3, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 448)), d4)
                mstore(add(a, 704), and(shr(25, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 640)), d0)
                mstore(add(a, 448), and(shr(46, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 64)), d2)
                mstore(add(a, 640), and(shr(2, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 384)), d2)
                mstore(add(a, 64), and(shr(21, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 416)), d3)
                mstore(add(a, 384), and(shr(39, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 608)), d4)
                mstore(add(a, 416), and(shr(56, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 736)), d3)
                mstore(add(a, 608), and(shr(8, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 480)), d0)
                mstore(add(a, 736), and(shr(23, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 128)), d4)
                mstore(add(a, 480), and(shr(37, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 768)), d4)
                mstore(add(a, 128), and(shr(50, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 672)), d1)
                mstore(add(a, 768), and(shr(62, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 256)), d3)
                mstore(add(a, 672), and(shr(9, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 512)), d1)
                mstore(add(a, 256), and(shr(19, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 160)), d0)
                mstore(add(a, 512), and(shr(28, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 96)), d3)
                mstore(add(a, 160), and(shr(36, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 576)), d3)
                mstore(add(a, 96), and(shr(43, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 544)), d2)
                mstore(add(a, 576), and(shr(49, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 352)), d1)
                mstore(add(a, 544), and(shr(54, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 224)), d2)
                mstore(add(a, 352), and(shr(58, mul(lane, repeat64)), mask64))
                lane := xor(mload(add(a, 320)), d0)
                mstore(add(a, 224), and(shr(61, mul(lane, repeat64)), mask64))
                lane := xor(saved, d1)
                mstore(add(a, 320), and(shr(63, mul(lane, repeat64)), mask64))
            }
            function chiRow(row) {
                let a := mload(row)
                let b := mload(add(row, 32))
                let c := mload(add(row, 64))
                let d := mload(add(row, 96))
                let e := mload(add(row, 128))
                mstore(row, xor(a, and(not(b), c)))
                mstore(add(row, 32), xor(b, and(not(c), d)))
                mstore(add(row, 64), xor(c, and(not(d), e)))
                mstore(add(row, 96), xor(d, and(not(e), a)))
                mstore(add(row, 128), xor(e, and(not(a), b)))
            }
            let end := add(constants, 224)
            for { let rc := add(constants, 32) } lt(rc, end) { rc := add(rc, 8) } {
                thetaRhoPi(statePtr)
                chiRow(statePtr)
                chiRow(add(statePtr, 160))
                chiRow(add(statePtr, 320))
                chiRow(add(statePtr, 480))
                chiRow(add(statePtr, 640))
                mstore(statePtr, xor(mload(statePtr), shr(192, mload(rc))))
            }
            // Only the state escapes. Reuse the temporary constant table on the next squeeze.
            mstore(0x40, constants)
        }
    }

    /// @dev Absorb the 40-byte calldata nonce followed by the digest. Emit 512 big-endian
    /// uint32 coefficients into the caller's 2,048-byte buffer.
    function hashToPointShake(uint256 nonceOff, bytes32 digest, uint256 cPtr) internal pure {
        uint256 state;
        assembly ("memory-safe") {
            function reverse64(x) -> v {
                let mask := 0x00ff00ff00ff00ff
                x := or(shl(8, and(x, mask)), and(shr(8, x), mask))
                mask := 0x0000ffff0000ffff
                x := or(shl(16, and(x, mask)), and(shr(16, x), mask))
                v := or(shl(32, and(x, 0xffffffff)), shr(32, x))
            }
            state := mload(0x40)
            mstore(0x40, add(state, 800))
            for { let i := 0 } lt(i, 40) { i := add(i, 8) } {
                mstore(add(state, shl(2, i)), reverse64(shr(192, calldataload(add(nonceOff, i)))))
            }
            mstore(0, digest)
            for { let i := 0 } lt(i, 32) { i := add(i, 8) } {
                mstore(add(add(state, 160), shl(2, i)), reverse64(shr(192, mload(i))))
            }
            // Clear remaining lanes even if the free memory held temporary compiler data.
            calldatacopy(add(state, 288), calldatasize(), 512)
            mstore(add(state, 288), 0x1f)
            mstore(add(state, 512), 0x8000000000000000)
        }

        uint256 count;
        while (count < 512) {
            keccakF1600(state);
            count = consumeRate(state, cPtr, count);
        }
        // Release the sponge workspace for the subsequent polynomial operations.
        assembly ("memory-safe") {
            mstore(0x40, state)
        }
    }

    /// @dev Consume one 136-byte rate block. A partial output word carries across squeezes.
    function consumeRate(uint256 state, uint256 cPtr, uint256 count) internal pure returns (uint256) {
        assembly ("memory-safe") {
            // In each of the 17 rate lanes the first output byte is the least significant.
            for { let p := state } lt(p, add(state, 544)) { p := add(p, 32) } {
                let lane := mload(p)
                for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                    let t := or(shl(8, and(lane, 255)), and(shr(8, lane), 255))
                    lane := shr(16, lane)
                    if lt(t, 61445) {
                        let word := add(cPtr, and(shl(2, count), not(31)))
                        mstore(word, or(shl(32, mload(word)), mod(t, 12289)))
                        count := add(count, 1)
                        if eq(count, 512) { break }
                    }
                }
                if eq(count, 512) { break }
            }
        }
        return count;
    }
}
