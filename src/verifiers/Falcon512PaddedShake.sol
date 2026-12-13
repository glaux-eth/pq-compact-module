// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Falcon512Padded} from "./Falcon512Padded.sol";
import {Shake256} from "./Shake256.sol";

/// @notice Round-3 padded Falcon-512 over a 32-byte message digest.
contract Falcon512PaddedShake is Falcon512Padded {
    uint8 public constant SUITE_ID = 1;

    function _hashToPoint(uint256 nonceOff, bytes32 digest, uint256 cPtr) internal pure override {
        Shake256.hashToPointShake(nonceOff, digest, cPtr);
    }
}
