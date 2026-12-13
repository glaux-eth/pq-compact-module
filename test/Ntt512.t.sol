// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Ntt512} from "../src/verifiers/Ntt512.sol";
import {TestBase} from "./TestBase.sol";

contract Ntt512Test is TestBase {
    uint256 private constant Q = 12289;

    function convert(bytes calldata pk) external pure returns (bytes memory) {
        return Ntt512.canonicalToNtt(pk);
    }

    function valid(bytes calldata key) external pure returns (bool) {
        return Ntt512.validateKey1024(key);
    }

    function _polynomial(bytes32 seed) private pure returns (uint256[512] memory coeffs) {
        for (uint256 i; i < 512; ++i) {
            coeffs[i] = uint256(keccak256(abi.encode(seed, i))) % Q;
        }
    }

    function _pack(uint256[512] memory coeffs) private pure returns (uint256 ptr) {
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, 2048))
            let src := coeffs
            for { let dst := ptr } lt(dst, add(ptr, 2048)) { dst := add(dst, 32) } {
                let w := 0
                for { let j := 0 } lt(j, 8) { j := add(j, 1) } {
                    w := or(shl(32, w), mload(src))
                    src := add(src, 32)
                }
                mstore(dst, w)
            }
        }
    }

    function _hashBuffer(uint256 ptr) private pure returns (bytes32 h) {
        assembly ("memory-safe") { h := keccak256(ptr, 2048) }
    }

    function testFuzzRoundTrip(bytes32 seed) public pure {
        uint256 ptr = _pack(_polynomial(seed));
        bytes32 original = _hashBuffer(ptr);
        Ntt512.nttForward(ptr);
        Ntt512.nttInverse(ptr);
        assertEq(_hashBuffer(ptr), original, "NTT round trip");
    }

    function _canonical(uint256[512] memory coeffs) private pure returns (bytes memory pk) {
        pk = new bytes(897);
        pk[0] = 0x09;
        uint256 bits;
        uint256 n;
        uint256 pos = 1;
        unchecked {
            for (uint256 i; i < 512; ++i) {
                bits = (bits << 14) | coeffs[i];
                n += 14;
                while (n >= 8) {
                    n -= 8;
                    pk[pos++] = bytes1(uint8(bits >> n));
                }
            }
        }
    }

    // Ordinary schoolbook multiplication, folding X^512 = -1. The bias
    // dominates 512 negative products, without changing the residue.
    function _schoolbook(uint256[512] memory a, uint256[512] memory b) private pure returns (uint256[512] memory c) {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 16384) { i := add(i, 32) } {
                let acc := mul(512, mul(12289, 12289))
                for { let j := 0 } iszero(gt(j, i)) { j := add(j, 32) } {
                    acc := add(acc, mul(mload(add(a, j)), mload(add(b, sub(i, j)))))
                }
                for { let j := add(i, 32) } lt(j, 16384) { j := add(j, 32) } {
                    acc := sub(acc, mul(mload(add(a, j)), mload(add(b, sub(add(i, 16384), j)))))
                }
                mstore(add(c, i), mod(acc, 12289))
            }
        }
    }

    function product(uint256[512] memory a, bytes calldata key) external pure returns (bytes32) {
        uint256 ptr = _pack(a);
        Ntt512.nttForward(ptr);
        Ntt512.pointwiseMul(ptr, key);
        Ntt512.nttInverse(ptr);
        return _hashBuffer(ptr);
    }

    /// forge-config: default.fuzz.runs = 16
    function testFuzzSchoolbook(bytes32 seedA, bytes32 seedB) public view {
        uint256[512] memory a = _polynomial(seedA);
        uint256[512] memory b = _polynomial(seedB);
        bytes memory key = this.convert(_canonical(b));
        assertEq(this.product(a, key), _hashBuffer(_pack(_schoolbook(a, b))), "negacyclic convolution");
    }

    function testWireNttOrderForX() public view {
        uint256[512] memory x;
        x[1] = 1;
        bytes memory key = this.convert(_canonical(x));
        // Evaluate X at 49^(2*rev9(i)+1). Advance by 49^2 in natural exponent order.
        uint256 expected = 49;
        for (uint256 i; i < 512; ++i) {
            uint256 j;
            for (uint256 k; k < 9; ++k) {
                j = (j << 1) | ((i >> k) & 1);
            }
            uint256 v = (uint256(uint8(key[2 * j])) << 8) | uint8(key[2 * j + 1]);
            assertEq(v, expected, "wire evaluation order");
            expected = mulmod(expected, 2401, Q);
        }
    }

    function testKeyLaneBounds() public view {
        bytes memory key = new bytes(1024);
        uint16[4] memory values = [uint16(12288), 12289, 32768, 65535];
        uint256[3] memory indices = [uint256(0), 15, 511];
        for (uint256 i; i < indices.length; ++i) {
            uint256 pos = 2 * indices[i];
            for (uint256 j; j < values.length; ++j) {
                key[pos] = bytes1(uint8(values[j] >> 8));
                key[pos + 1] = bytes1(uint8(values[j]));
                assertTrue(this.valid(key) == (j == 0), "key lane range");
            }
            key[pos] = 0;
            key[pos + 1] = 0;
        }
    }

    function testInvalidCanonicalKey() public {
        uint256[512] memory coeffs;
        coeffs[511] = 12289;
        bytes memory pk = _canonical(coeffs);
        vm.expectRevert(Ntt512.InvalidCanonicalKey.selector);
        this.convert(pk);
        coeffs[511] = 0;
        coeffs[0] = 16383;
        pk = _canonical(coeffs);
        vm.expectRevert(Ntt512.InvalidCanonicalKey.selector);
        this.convert(pk);
        coeffs[0] = 0;
        pk = _canonical(coeffs);
        pk[0] = 0x08;
        vm.expectRevert(Ntt512.InvalidCanonicalKey.selector);
        this.convert(pk);
        vm.expectRevert(Ntt512.InvalidCanonicalKey.selector);
        this.convert(new bytes(896));
    }
}
