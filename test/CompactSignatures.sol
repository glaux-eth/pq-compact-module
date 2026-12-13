// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {TestBase} from "./TestBase.sol";
import {CompactModule} from "../src/CompactModule.sol";
import {CompactCodec} from "../src/lib/CompactCodec.sol";
import {CompactDigest} from "../src/lib/CompactDigest.sol";

abstract contract CompactSignatures is TestBase {
    CompactModule internal moduleB;
    uint32 internal signingEpoch = 1;
    bytes[4] internal seatKeys;

    uint256 private _moduleSalt;

    // Load initcode from the build so the test contract itself fits under EIP-170.
    function _deployModule(
        address account,
        bytes32 root,
        bytes32 domainTag,
        address verifier,
        uint8 seatMask,
        bytes[4] memory keys
    ) internal returns (CompactModule module) {
        bytes memory init = bytes.concat(
            vm.getCode("CompactModule.sol:CompactModule"),
            abi.encode(account, root, domainTag, verifier, seatMask, keys)
        );
        uint256 salt = ++_moduleSalt;
        assembly ("memory-safe") {
            module := create2(0, add(init, 32), mload(init), salt)
            if iszero(module) {
                let ptr := mload(0x40)
                returndatacopy(ptr, 0, returndatasize())
                revert(ptr, returndatasize())
            }
        }
    }

    function _fakeKey(uint8 seed, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        out[0] = bytes1(seed);
        out[len - 1] = bytes1(uint8(seed ^ 0xff));
    }

    function _padSig(bytes32 digest, bytes memory key) internal pure returns (bytes memory sig) {
        sig = new bytes(CompactCodec.FALCON512_PADDED_SIG_LEN);
        bytes32 tag = keccak256(abi.encodePacked(digest, key));
        for (uint256 i; i < 32; ++i) {
            sig[i] = tag[i];
        }
    }

    function _minimalValueBytes(uint256 v) internal pure returns (bytes memory out) {
        if (v == 0) return new bytes(0);
        uint256 n;
        uint256 t = v;
        while (t != 0) {
            ++n;
            t >>= 8;
        }
        out = new bytes(n);
        for (uint256 i; i < n; ++i) {
            out[n - 1 - i] = bytes1(uint8(v >> (i * 8)));
        }
    }

    function _singleCallBytes(address to, uint256 value, uint32 minCallGas, bytes memory data)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory valEnc = _minimalValueBytes(value);
        return abi.encodePacked(uint8(1), to, uint8(valEnc.length), valEnc, minCallGas, uint24(data.length), data);
    }

    function _expectedSingleCallHash(address to, uint256 value, uint32 minCallGas, bytes memory data)
        internal
        pure
        returns (bytes32)
    {
        bytes32 callH = keccak256(abi.encode(CompactCodec.CALL_TYPEHASH, to, value, minCallGas, keccak256(data)));
        return keccak256(abi.encodePacked(callH));
    }

    function _buildSpendCalldata(
        uint40 validUntil,
        uint8 seatA,
        uint8 seatB,
        uint64 nonce,
        bytes memory calls,
        bytes32 callsHash
    ) internal view returns (bytes memory) {
        (bytes32 digestA, bytes32 digestB) = CompactDigest.compactSpendPairDigests(
            CompactDigest.SpendParams({
                account: moduleB.ACCOUNT(),
                pqRoot: moduleB.ENROLLED_PQ_ROOT(),
                chainId: block.chainid,
                schemeEpoch: signingEpoch,
                scheme: address(moduleB),
                schemeCodeHash: address(moduleB).codehash,
                policyHash: moduleB.POLICY_HASH(),
                nonce: nonce,
                validUntil: validUntil,
                callsHash: callsHash,
                seatA: seatA,
                seatB: seatB
            })
        );
        bytes memory sigA = _padSig(digestA, seatKeys[seatA]);
        bytes memory sigB = _padSig(digestB, seatKeys[seatB]);
        return abi.encodePacked(CompactCodec.SEL_COMPACT_SPEND, validUntil, seatA, seatB, sigA, sigB, calls);
    }

    function _build1271Sig(uint40 validUntil, uint8 seatA, uint8 seatB, bytes32 appHash)
        internal
        view
        returns (bytes memory)
    {
        (bytes32 digestA, bytes32 digestB) = CompactDigest.compactMessagePairDigests(
            CompactDigest.MessageParams({
                account: moduleB.ACCOUNT(),
                pqRoot: moduleB.ENROLLED_PQ_ROOT(),
                chainId: block.chainid,
                schemeEpoch: signingEpoch,
                scheme: address(moduleB),
                schemeCodeHash: address(moduleB).codehash,
                policyHash: moduleB.POLICY_HASH(),
                validUntil: validUntil,
                appHash: appHash,
                seatA: seatA,
                seatB: seatB
            })
        );
        return abi.encodePacked(
            validUntil, seatA, seatB, _padSig(digestA, seatKeys[seatA]), _padSig(digestB, seatKeys[seatB])
        );
    }
}
