// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {FalconVectors} from "./FalconVectors.sol";
import {Falcon512Padded} from "../src/verifiers/Falcon512Padded.sol";
import {Falcon512PaddedKeccak} from "../src/verifiers/Falcon512PaddedKeccak.sol";
import {Falcon512Codec} from "../src/verifiers/Falcon512Codec.sol";
import {Shake256} from "../src/verifiers/Shake256.sol";
import {Ntt512} from "../src/verifiers/Ntt512.sol";

interface BoundaryJson {
    function parseJsonIntArray(string calldata doc, string calldata path) external pure returns (int256[] memory);
    function parseJsonInt(string calldata doc, string calldata path) external pure returns (int256);
    function parseJsonBool(string calldata doc, string calldata path) external pure returns (bool);
}

/// @dev Expose production primitives so the differential tests can locate a discrepancy.
contract FalconComponents is Falcon512PaddedKeccak {
    function decode(bytes calldata sig) external pure returns (bool ok, uint256 norm, bytes32 packedHash) {
        uint256[64] memory s2;
        uint256 ptr;
        uint256 off;
        assembly ("memory-safe") {
            ptr := s2
            off := sig.offset
        }
        (ok, norm) = Falcon512Codec.decodePaddedSig666(off, ptr);
        assembly ("memory-safe") { packedHash := keccak256(ptr, 2048) }
    }

    function components(uint8 suite, bytes calldata sig, bytes calldata key, bytes32 digest)
        external
        pure
        returns (bytes32 point, bytes32 decoded, uint256 norm)
    {
        uint256 s2;
        uint256 c;
        uint256 off;
        assembly ("memory-safe") {
            s2 := mload(0x40)
            c := add(s2, 2048)
            mstore(0x40, add(c, 2048))
            off := sig.offset
        }
        (bool ok, uint256 normS2) = Falcon512Codec.decodePaddedSig666(off, s2);
        require(ok, "KAT decoder");
        if (suite == 1) Shake256.hashToPointShake(off + 1, digest, c);
        else _hashToPoint(off + 1, digest, c);
        assembly ("memory-safe") {
            point := keccak256(c, 2048)
            decoded := keccak256(s2, 2048)
        }
        Ntt512.nttForward(s2);
        Ntt512.pointwiseMul(s2, key);
        Ntt512.nttInverse(s2);
        norm = Falcon512Codec.squaredNorm(c, s2, normS2);
    }

    function normForPrefix(int256[] calldata coeffs, uint256 normS2) external pure returns (uint256 norm, bool valid) {
        uint256[64] memory c;
        uint256[64] memory t;
        require(coeffs.length <= 512);
        for (uint256 i; i < coeffs.length; ++i) {
            uint256 x = uint256((coeffs[i] + 12289) % 12289);
            c[i >> 3] |= x << (32 * (7 - (i & 7)));
        }
        uint256 cPtr;
        uint256 tPtr;
        assembly ("memory-safe") {
            cPtr := c
            tPtr := t
        }
        norm = Falcon512Codec.squaredNorm(cPtr, tPtr, normS2);
        valid = Falcon512Codec.verifyNorm(cPtr, tPtr, normS2);
    }
}

contract VerifierVectorsTest is FalconVectors {
    BoundaryJson private constant boundary = BoundaryJson(address(vm));
    Falcon512Padded private shake;
    Falcon512Padded private keccak;
    FalconComponents private probe;

    function setUp() public {
        shake = Falcon512Padded(_deployArtifact("Falcon512PaddedShake.sol:Falcon512PaddedShake"));
        keccak = Falcon512Padded(_deployArtifact("Falcon512PaddedKeccak.sol:Falcon512PaddedKeccak"));
        probe = FalconComponents(_deployArtifact("VerifierVectors.t.sol:FalconComponents"));
    }

    function _target(uint8 suite) private view returns (Falcon512Padded) {
        return suite == 1 ? shake : keccak;
    }

    function _polyHash(uint256[] memory coefficients) private pure returns (bytes32 h) {
        require(coefficients.length == 512, "expected 512 coefficients");
        uint256[64] memory words;
        for (uint256 i; i < 512; ++i) {
            require(coefficients[i] < 12289, "invalid reference residue");
            words[i >> 3] |= coefficients[i] << (32 * (7 - (i & 7)));
        }
        assembly ("memory-safe") { h := keccak256(words, 2048) }
    }

    function _signedPolyHash(int256[] memory coefficients) private pure returns (bytes32) {
        uint256[] memory residues = new uint256[](512);
        for (uint256 i; i < coefficients.length; ++i) {
            int256 x = coefficients[i];
            require(x >= -2047 && x <= 2047, "invalid reference coefficient");
            residues[i] = uint256(x < 0 ? 12289 + x : x);
        }
        return _polyHash(residues);
    }

    function _checkKat(uint8 suite, Kat memory v) private view {
        Falcon512Padded verifier = _target(suite);
        assertEq(keccak256(verifier.canonicalToNttKey(v.pk897)), keccak256(v.hNtt1024), "derived NTT key");
        // External pure calls compile to STATICCALL, including this direct call to production.
        assertTrue(verifier.verify(v.digest32, v.hNtt1024, v.sig666), "valid KAT");
        assertTrue(!_target(3 - suite).verify(v.digest32, v.hNtt1024, v.sig666), "cross-suite acceptance");
        (bytes32 c, bytes32 s2, uint256 total) = probe.components(suite, v.sig666, v.hNtt1024, v.digest32);
        assertEq(c, _polyHash(v.c), "hash-to-point coefficients");
        assertEq(v.s2.length, 512, "decoded length");
        assertEq(s2, _signedPolyHash(v.s2), "decoded coefficients");
        assertEq(total, v.normSq, "combined squared norm");
    }

    function _positive(uint8 suite) private view {
        Kat[] memory vectors = _kats(suite);
        assertTrue(vectors.length >= 16, "KAT count");
        for (uint256 i; i < vectors.length; ++i) {
            _checkKat(suite, vectors[i]);
        }
    }

    function testRound3KnownAnswers() public view {
        _positive(1);
    }

    function testKeccakKnownAnswers() public view {
        _positive(2);
    }

    function _reject(Falcon512Padded verifier, Kat memory v) private pure {
        assertTrue(!verifier.verify(v.digest32, v.hNtt1024, v.sig666), "accepted altered input");
    }

    function _flip(Falcon512Padded verifier, Kat memory v, bytes memory field, uint256 pos, bytes1 mask) private pure {
        field[pos] ^= mask;
        _reject(verifier, v);
        field[pos] ^= mask;
    }

    function _bitsUsed(int256[] memory s2) private pure returns (uint256 n) {
        for (uint256 i; i < s2.length; ++i) {
            int256 x = s2[i];
            n += 9 + (uint256(x < 0 ? -x : x) >> 7);
        }
    }

    function _tamper(uint8 suite) private view {
        Kat[] memory vectors = _kats(suite);
        uint256 bits;
        uint256 k;
        for (; k < vectors.length; ++k) {
            bits = _bitsUsed(vectors[k].s2);
            if ((bits & 7) != 0 && ((bits + 7) >> 3) < 624) break;
        }
        require(k < vectors.length, "need a partial final byte and trailing padding");
        Kat memory v = vectors[k];
        Falcon512Padded verifier = _target(suite);
        assertTrue(verifier.verify(v.digest32, v.hNtt1024, v.sig666), "original KAT");

        _flip(verifier, v, v.hNtt1024, 0, 0x01);
        _flip(verifier, v, v.hNtt1024, 512, 0x01);
        _flip(verifier, v, v.hNtt1024, 1023, 0x01);
        bytes1[4] memory headers = [bytes1(0x29), 0x38, 0x3b, 0x00];
        for (uint256 i; i < headers.length; ++i) {
            v.sig666[0] = headers[i];
            _reject(verifier, v);
        }
        v.sig666[0] = 0x39;
        _flip(verifier, v, v.sig666, 1, 0x01);
        _flip(verifier, v, v.sig666, 20, 0x01);
        _flip(verifier, v, v.sig666, 40, 0x01);
        _flip(verifier, v, v.sig666, 41, 0x01);
        _flip(verifier, v, v.sig666, 41 + bits / 16, 0x80);
        uint256 last = 41 + (bits - 1) / 8;
        _flip(verifier, v, v.sig666, last, 0x80);
        _flip(verifier, v, v.sig666, last, 0x01);
        _flip(verifier, v, v.sig666, last + 1, 0x01);
        _flip(verifier, v, v.sig666, 665, 0x01);
        uint256[3] memory bit = [uint256(0), 127, 255];
        for (uint256 i; i < bit.length; ++i) {
            v.digest32 ^= bytes32(uint256(1) << bit[i]);
            _reject(verifier, v);
            v.digest32 ^= bytes32(uint256(1) << bit[i]);
        }
    }

    function testRound3InputMutations() public view {
        _tamper(1);
    }

    function testKeccakInputMutations() public view {
        _tamper(2);
    }

    function testWireLengthsAndEnrolledKeyGuard() public view {
        uint256[5] memory sigLens = [uint256(0), 41, 665, 667, 1024];
        uint256[4] memory keyLens = [uint256(0), 897, 1023, 1025];
        for (uint8 suite = 1; suite <= 2; ++suite) {
            Kat memory v = _kats(suite)[0];
            Falcon512Padded verifier = _target(suite);
            for (uint256 j; j < sigLens.length; ++j) {
                bytes memory sig = _resize(v.sig666, sigLens[j]);
                assertTrue(!verifier.verify(v.digest32, v.hNtt1024, sig), "bad signature length");
            }
            for (uint256 j; j < keyLens.length; ++j) {
                bytes memory key = keyLens[j] == 897 ? v.pk897 : _resize(v.hNtt1024, keyLens[j]);
                assertTrue(!verifier.verify(v.digest32, key, v.sig666), "bad key length");
            }
            uint16[3] memory bad = [uint16(12289), 32768, 65535];
            uint256[3] memory index = [uint256(0), 15, 511];
            for (uint256 j; j < index.length; ++j) {
                uint256 p = index[j] * 2;
                bytes1 hi = v.hNtt1024[p];
                bytes1 lo = v.hNtt1024[p + 1];
                for (uint256 b; b < bad.length; ++b) {
                    v.hNtt1024[p] = bytes1(uint8(bad[b] >> 8));
                    v.hNtt1024[p + 1] = bytes1(uint8(bad[b]));
                    _reject(verifier, v);
                }
                v.hNtt1024[p] = hi;
                v.hNtt1024[p + 1] = lo;
            }
        }
    }

    function _resize(bytes memory src, uint256 n) private pure returns (bytes memory dst) {
        dst = new bytes(n);
        uint256 copied = src.length < n ? src.length : n;
        assembly ("memory-safe") { mcopy(add(dst, 32), add(src, 32), copied) }
    }

    function _one(bytes memory sig, uint256 bit) private pure {
        sig[41 + (bit >> 3)] |= bytes1(uint8(128 >> (bit & 7)));
    }

    // Encode zero coefficients. Adding one to the unary prefix encodes +128.
    function _zeros(uint256 count, uint256 longer) private pure returns (bytes memory sig, uint256 pos) {
        sig = new bytes(666);
        sig[0] = 0x39;
        for (uint256 i; i < count; ++i) {
            pos += i < longer ? 10 : 9;
            _one(sig, pos - 1);
        }
    }

    function _badCodec(bytes memory sig) private view {
        (bool ok,,) = probe.decode(sig);
        assertTrue(!ok, "accepted malformed coefficient stream");
        bytes memory key = new bytes(1024);
        assertTrue(!shake.verify(0, key, sig) && !keccak.verify(0, key, sig), "accepted malformed signature");
    }

    function testNegativeZeroMagnitudeAndUnderrun() public view {
        (bytes memory sig,) = _zeros(512, 0);
        (bool ok, uint256 norm,) = probe.decode(sig);
        assertTrue(ok && norm == 0, "zero coefficient stream control");
        uint256[3] memory indices = [uint256(0), 255, 511];
        for (uint256 i; i < indices.length; ++i) {
            uint256 sign = 9 * indices[i];
            _one(sig, sign);
            _badCodec(sig);
            sig[41 + (sign >> 3)] ^= bytes1(uint8(128 >> (sign & 7)));
        }
        // Sixteen unary zeros followed by a terminator encode +2048.
        sig = new bytes(666);
        sig[0] = 0x39;
        _one(sig, 24);
        for (uint256 i; i < 511; ++i) {
            _one(sig, 25 + i * 9 + 8);
        }
        _badCodec(sig);
        sig = new bytes(666);
        sig[0] = 0x39;
        _badCodec(sig);
        // 4992 bits encode 511 values. The last eight bits provide only the sign and low part.
        uint256 used;
        (sig, used) = _zeros(511, 393);
        assertEq(used, 4992, "truncation fixture alignment");
        _badCodec(sig);
    }

    function testRound3ExactNormSignatures() public view {
        Kat[] memory vectors = _kats(1);
        string memory doc = vm.readFile(string.concat(VECTOR_DIR, "boundary_vectors.json"));
        for (uint256 i; i < 2; ++i) {
            string memory p = string.concat(".wireNorm[", json.toString(i), "]");
            Kat memory v = vectors[json.parseJsonUint(doc, string.concat(p, ".katIndex"))];
            bytes memory sig = json.parseJsonBytes(doc, string.concat(p, ".sig666"));
            uint256 norm = json.parseJsonUint(doc, string.concat(p, ".normSq"));
            bool accepted = boundary.parseJsonBool(doc, string.concat(p, ".accepted"));
            assertEq(norm, 34_034_726 + i, "wire norm fixture coverage");
            assertTrue(accepted == (i == 0), "wire norm fixture decision");
            (,, uint256 measured) = probe.components(1, sig, v.hNtt1024, v.digest32);
            assertEq(measured, norm, "wire signature squared norm");
            assertTrue(shake.verify(v.digest32, v.hNtt1024, sig) == accepted, "wire signature decision");
        }
    }

    function testNormAndCoefficientBoundaryVectors() public view {
        string memory doc = vm.readFile(string.concat(VECTOR_DIR, "boundary_vectors.json"));
        for (uint256 i; i < 2; ++i) {
            string memory p = string.concat(".norm[", json.toString(i), "]");
            int256[] memory prefix = boundary.parseJsonIntArray(doc, string.concat(p, ".s1Prefix"));
            (uint256 total, bool valid) =
                probe.normForPrefix(prefix, json.parseJsonUint(doc, string.concat(p, ".normS2")));
            assertEq(total, json.parseJsonUint(doc, string.concat(p, ".normSq")), "boundary squared norm");
            assertTrue(valid == boundary.parseJsonBool(doc, string.concat(p, ".accepted")), "boundary decision");
        }
        for (uint256 i; i < 4; ++i) {
            string memory p = string.concat(".centering[", json.toString(i), "]");
            int256[] memory prefix = new int256[](1);
            prefix[0] = boundary.parseJsonInt(doc, string.concat(p, ".residue"));
            int256 centered = boundary.parseJsonInt(doc, string.concat(p, ".centered"));
            (uint256 total,) = probe.normForPrefix(prefix, 0);
            assertEq(total, uint256(centered * centered), "centered norm");
        }
        bytes memory sig = json.parseJsonBytes(doc, ".coefficient.sig666");
        (bool ok, uint256 norm, bytes32 decoded) = probe.decode(sig);
        assertTrue(ok, "boundary coefficient signature");
        assertEq(norm, json.parseJsonUint(doc, ".coefficient.normS2"), "boundary coefficient norm");
        assertEq(decoded, _signedPolyHash(boundary.parseJsonIntArray(doc, ".coefficient.s2Prefix")), "signed limits");
    }

    function testTenthShakeRateBlock() public view {
        string memory doc = vm.readFile(string.concat(VECTOR_DIR, "boundary_vectors.json"));
        bytes memory transcript = json.parseJsonBytes(doc, ".shake.transcript72");
        assertEq(transcript.length, 72, "SHAKE transcript length");
        uint256[25] memory state;
        // Absorb a single padded rate block, little-endian within each Keccak lane.
        for (uint256 i; i < transcript.length; ++i) {
            state[i >> 3] |= uint256(uint8(transcript[i])) << (8 * (i & 7));
        }
        state[9] = 0x1f;
        state[16] = 0x8000000000000000;
        uint256 ptr;
        assembly ("memory-safe") { ptr := state }
        for (uint256 i; i < 10; ++i) {
            Shake256.keccakF1600(ptr);
        }
        bytes memory block10 = new bytes(136);
        for (uint256 i; i < block10.length; ++i) {
            block10[i] = bytes1(uint8(state[i >> 3] >> (8 * (i & 7))));
        }
        assertEq(keccak256(block10), keccak256(json.parseJsonBytes(doc, ".shake.block10")), "tenth SHAKE rate block");
    }

    function testSamplerContinuesIntoTenthRateBlock() public view {
        string memory doc = vm.readFile(string.concat(VECTOR_DIR, "boundary_vectors.json"));
        bytes memory stream = json.parseJsonBytes(doc, ".sampler.inputU16BE");
        assertEq(stream.length, 2 * json.parseJsonUint(doc, ".sampler.draws"), "draw count");
        uint256[64] memory output;
        uint256 count;
        for (uint256 offset; offset < stream.length; offset += 136) {
            uint256[17] memory rate;
            for (uint256 j; j < 136 && offset + j < stream.length; ++j) {
                rate[j >> 3] |= uint256(uint8(stream[offset + j])) << (8 * (j & 7));
            }
            uint256 statePtr;
            uint256 cPtr;
            assembly ("memory-safe") {
                statePtr := rate
                cPtr := output
            }
            if (offset == 9 * 136) assertEq(count, 511, "ninth block ends short");
            count = Shake256.consumeRate(statePtr, cPtr, count);
        }
        assertEq(count, 512, "tenth block completes point");
        assertEq(keccak256(abi.encode(output)), _polyHash(json.parseJsonUintArray(doc, ".sampler.c")), "sampled point");
    }
}
