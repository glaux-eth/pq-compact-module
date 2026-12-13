// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxV050Fixture} from "./GlauxV050Integration.t.sol";
import {GasFrameMeter} from "./GasReport.t.sol";
import {FalconVectors} from "./FalconVectors.sol";
import {CompactModule} from "../src/CompactModule.sol";
import {CompactDigest} from "../src/lib/CompactDigest.sol";
import {CompactCodec} from "../src/lib/CompactCodec.sol";
import {ICompactVerifier} from "../src/verifiers/ICompactVerifier.sol";

contract FalconFrameMeter is GasFrameMeter {
    function verify(address verifier, bytes32 digest, bytes calldata key, bytes calldata sig)
        external
        view
        returns (uint256 used)
    {
        require(ICompactVerifier(verifier).verify(digest, key, sig), "single Falcon signature");
        return vm.lastCallGas().gasTotalUsed;
    }
}

/// @dev Start with the enrolled module at epoch 1. The clone, core, relay, verifier and spend execute their real code.
abstract contract FalconGlauxTest is GlauxV050Fixture, FalconVectors {
    address private constant RECIPIENT = address(0xfa1c0123);
    address private verifier;
    FalconFrameMeter private meter;

    event log_named_uint(string key, uint256 val);
    event log_named_bytes32(string key, bytes32 val);

    function _suiteId() internal pure virtual returns (uint8);

    function setUp() public override {
        _setUpAccount();
        uint8 suite = _suiteId();
        verifier = _deployArtifact(suite == 1 ? "Falcon512PaddedShake" : "Falcon512PaddedKeccak");
        string memory kats = _file(suite);
        for (uint256 i; i < 3; ++i) {
            string memory row = string.concat(".vectors[", json.toString(i), "]");
            require(json.parseJsonUint(kats, string.concat(row, ".seat")) == i);
            seatKeys[i] = json.parseJsonBytes(kats, string.concat(row, ".hNtt1024"));
        }
        moduleB = _deployModule(account, root, keccak256("compact-test"), verifier, 7, seatKeys);
        assertEq(moduleB.SUITE_ID(), suite, "enrolled suite");
        assertEq(
            moduleB.POLICY_HASH(),
            CompactDigest.policyHash(suite, verifier.codehash, moduleB.KEYS_HASH(), 7, keccak256("compact-test")),
            "policy suite"
        );
        vm.store(account, _slot("state"), bytes32(INITIAL | (1 << 56)));
        vm.store(account, _slot("module"), bytes32(uint256(uint160(address(moduleB))) | (1 << 160)));
        vm.store(account, _slot("moduleHash"), address(moduleB).codehash);
        vm.deal(account, 1 ether);
        meter = new FalconFrameMeter();
    }

    function _digests() private view returns (bytes32[4] memory d) {
        bytes32 callsHash = _expectedSingleCallHash(RECIPIENT, 1, 30_000, "");
        (d[0], d[1]) = CompactDigest.compactSpendPairDigests(
            CompactDigest.SpendParams({
                account: account,
                pqRoot: root,
                chainId: block.chainid,
                schemeEpoch: 1,
                scheme: address(moduleB),
                schemeCodeHash: address(moduleB).codehash,
                policyHash: moduleB.POLICY_HASH(),
                nonce: 9,
                validUntil: EXPIRY,
                callsHash: callsHash,
                seatA: 0,
                seatB: 1
            })
        );
        (d[2], d[3]) = CompactDigest.compactMessagePairDigests(
            CompactDigest.MessageParams({
                account: account,
                pqRoot: root,
                chainId: block.chainid,
                schemeEpoch: 1,
                scheme: address(moduleB),
                schemeCodeHash: address(moduleB).codehash,
                policyHash: moduleB.POLICY_HASH(),
                validUntil: EXPIRY,
                appHash: root,
                seatA: 0,
                seatB: 1
            })
        );
    }

    /// @dev The offline generator reads these public digests before signing, including the deployed immutable values.
    function test_signingDigests() public {
        bytes32[4] memory d = _digests();
        for (uint256 i; i < 4; ++i) {
            emit log_named_bytes32(
                string.concat("Falcon request ", json.toString(_suiteId()), "/", json.toString(i)), d[i]
            );
        }
    }

    function _signature(uint256 i) private view returns (bytes32 digest, bytes memory sig) {
        string memory file = vm.readFile(string.concat(VECTOR_DIR, "glaux_kats.json"));
        string memory row = string.concat(".vectors[", json.toString(4 * (uint256(_suiteId()) - 1) + i), "]");
        digest = bytes32(json.parseJsonBytes(file, string.concat(row, ".digest32")));
        sig = json.parseJsonBytes(file, string.concat(row, ".sig666"));
    }

    function test_oneSignatureGas() public {
        (bytes32 digest, bytes memory sig) = _signature(0);
        emit log_named_uint("1-sig verify", meter.verify(verifier, digest, seatKeys[0], sig));
    }

    function test_twoOfThreeSpendGas() public {
        (, bytes memory a) = _signature(0);
        (, bytes memory b) = _signature(1);
        bytes memory data = abi.encodePacked(
            CompactCodec.SEL_COMPACT_SPEND, EXPIRY, uint8(0), uint8(1), a, b, _singleCallBytes(RECIPIENT, 1, 30_000, "")
        );
        emit log_named_uint("2-of-3 Glaux spend", meter.spend(account, data));
        assertEq(RECIPIENT.balance, 1, "recipient paid");
        assertEq(vm.load(account, _slot("state")), bytes32((INITIAL | (1 << 56)) + 1), "nonce advanced");
    }

    function test_staticRelayGas() public {
        (, bytes memory a) = _signature(2);
        (, bytes memory b) = _signature(3);
        bytes memory data =
            abi.encodeCall(CompactModule.isValidSignature, (root, abi.encodePacked(EXPIRY, uint8(0), uint8(1), a, b)));
        vm.expectCall(CHECKS, abi.encodeWithSignature("relaySignature(bytes)", data), 1);
        emit log_named_uint("ERC-1271 static relay", meter.validate(account, data));
    }
}

contract ShakeGlauxTest is FalconGlauxTest {
    function _suiteId() internal pure override returns (uint8) {
        return 1;
    }
}

contract KeccakGlauxTest is FalconGlauxTest {
    function _suiteId() internal pure override returns (uint8) {
        return 2;
    }
}
