// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Falcon512Padded} from "./Falcon512Padded.sol";

/// @notice Glaux suite 2. Block k is keccak256(nonce40 || digest32 || uint32be(k)), starting at zero.
contract Falcon512PaddedKeccak is Falcon512Padded {
    uint8 public constant SUITE_ID = 2;

    function _hashToPoint(uint256 nonceOff, bytes32 digest, uint256 cPtr) internal pure override {
        assembly ("memory-safe") {
            // Write the four-byte candidate and advance only on acceptance. A
            // rejected draw is overwritten by the next one at the same address.
            function sample(dst, candidate) -> next {
                mstore(0, mod(candidate, 12289))
                mcopy(dst, 28, 4)
                next := add(dst, shl(2, lt(candidate, 61445)))
            }
            let input := mload(0x40)
            calldatacopy(input, nonceOff, 40)
            mstore(add(input, 40), digest)
            let end := add(cPtr, 2048)
            for { let counter := 0 } lt(cPtr, end) { counter := add(counter, 1) } {
                mstore(add(input, 72), shl(224, counter))
                let blockWords := keccak256(input, 76)
                // A full block can emit at most 64 bytes.
                switch lt(sub(end, cPtr), 64)
                case 0 {
                    for { let group := 0 } lt(group, 4) { group := add(group, 1) } {
                        let t := shr(240, blockWords)
                        mstore(0, mod(t, 12289))
                        mcopy(cPtr, 28, 4)
                        cPtr := add(cPtr, shl(2, lt(t, 61445)))
                        t := and(shr(224, blockWords), 0xffff)
                        mstore(0, mod(t, 12289))
                        mcopy(cPtr, 28, 4)
                        cPtr := add(cPtr, shl(2, lt(t, 61445)))
                        t := and(shr(208, blockWords), 0xffff)
                        mstore(0, mod(t, 12289))
                        mcopy(cPtr, 28, 4)
                        cPtr := add(cPtr, shl(2, lt(t, 61445)))
                        t := and(shr(192, blockWords), 0xffff)
                        mstore(0, mod(t, 12289))
                        mcopy(cPtr, 28, 4)
                        cPtr := add(cPtr, shl(2, lt(t, 61445)))
                        blockWords := shl(64, blockWords)
                    }
                }
                default {
                    for { let i := 0 } and(lt(i, 16), lt(cPtr, end)) { i := add(i, 1) } {
                        cPtr := sample(cPtr, shr(240, blockWords))
                        blockWords := shl(16, blockWords)
                    }
                }
            }
        }
    }
}
