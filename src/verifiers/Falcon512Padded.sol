// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ICompactVerifier} from "./ICompactVerifier.sol";
import {Ntt512} from "./Ntt512.sol";
import {Falcon512Codec} from "./Falcon512Codec.sol";

abstract contract Falcon512Padded is ICompactVerifier {
    function canonicalToNttKey(bytes calldata pk897) external pure returns (bytes memory) {
        return Ntt512.canonicalToNtt(pk897);
    }

    function verify(bytes32 digest, bytes calldata key, bytes calldata signature) external pure returns (bool) {
        if (signature.length != 666 || !Ntt512.validateKey1024(key)) return false;
        uint256 s2;
        uint256 c;
        uint256 sigOff;
        assembly ("memory-safe") {
            s2 := mload(0x40)
            c := add(s2, 2048)
            mstore(0x40, add(c, 2048))
            sigOff := signature.offset
        }
        (bool ok, uint256 normS2) = Falcon512Codec.decodePaddedSig666(sigOff, s2);
        if (!ok || normS2 > 34_034_726) return false;
        _hashToPoint(sigOff + 1, digest, c);
        Ntt512.nttForward(s2);
        Ntt512.pointwiseMul(s2, key);
        Ntt512.nttInverse(s2);
        return Falcon512Codec.verifyNorm(c, s2, normS2);
    }

    function _hashToPoint(uint256 nonceOff, bytes32 digest, uint256 cPtr) internal pure virtual;
}
