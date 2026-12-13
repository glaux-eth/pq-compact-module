// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {CompactSignatures} from "./CompactSignatures.sol";
import {CompactModule} from "../src/CompactModule.sol";
import {ICompactVerifier} from "../src/verifiers/ICompactVerifier.sol";
import {CompactCodec} from "../src/lib/CompactCodec.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";

contract MockFalconVerifier is ICompactVerifier {
    function verify(bytes32 digest, bytes calldata key, bytes calldata signature) external pure returns (bool) {
        if (signature.length != CompactCodec.FALCON512_PADDED_SIG_LEN || key.length == 0) return false;
        bytes32 expectedTag = keccak256(abi.encodePacked(digest, key));
        return bytes32(signature[0:32]) == expectedTag;
    }
}

contract CloneHarness {
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 private constant PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
    uint256 private constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 private constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;

    function _sload(uint256 slot) private view returns (uint256 v) {
        assembly ("memory-safe") {
            v := sload(slot)
        }
    }

    function _sstore(uint256 slot, uint256 v) private {
        assembly ("memory-safe") {
            sstore(slot, v)
        }
    }

    function configure(uint256 st, bytes32 pqRoot, address modAddr, uint32 modEpoch, bytes32 modHash) external {
        uint256 modWord = uint256(uint160(modAddr)) | (uint256(modEpoch) << 160);
        _sstore(STATE_SLOT, st);
        _sstore(PQ_ROOT_SLOT, uint256(pqRoot));
        _sstore(MODULE_SLOT, modWord);
        _sstore(MODULE_HASH_SLOT, uint256(modHash));
    }

    function readState() external view returns (uint256 st) {
        return _sload(STATE_SLOT);
    }

    /// @dev Mirrors GlauxAccount forwarding isValidSignature into B via DELEGATECALL inside a view/static or nonpayable frame.
    function forwardIsValidSignature(bytes32 hash, bytes calldata signature) external returns (bytes4) {
        address target = address(uint160(_sload(MODULE_SLOT)));
        (bool ok, bytes memory ret) =
            target.delegatecall(abi.encodeWithSelector(CompactModule.isValidSignature.selector, hash, signature));
        if (!ok || ret.length != 32) return 0xffffffff;
        return abi.decode(ret, (bytes4));
    }

    function forwardValidateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missing)
        external
        returns (uint256)
    {
        address target = address(uint160(_sload(MODULE_SLOT)));
        (bool ok, bytes memory ret) =
            target.delegatecall(abi.encodeWithSelector(CompactModule.validateUserOp.selector, op, userOpHash, missing));
        require(ok && ret.length == 32, "validateUserOp forward failed");
        return abi.decode(ret, (uint256));
    }

    fallback() external payable {
        address target = address(uint160(_sload(MODULE_SLOT)));
        assembly ("memory-safe") {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }

    receive() external payable {}
}

contract TargetReceiver {
    error ChildFailure();
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 private constant LOCK = 1 << 57;

    uint256 public callsCount;
    uint256 public lastValue;
    bytes public lastData;
    bool public sawLockSet;
    bytes4 public callback1271Result;

    function ping(bytes calldata payload) external payable {
        ++callsCount;
        lastValue = msg.value;
        lastData = payload;
        uint256 st = CloneHarness(payable(msg.sender)).readState();
        sawLockSet = (st & LOCK) != 0;
    }

    function pingWithStaticCallback(bytes32 msgHash, bytes calldata sig1271) external {
        ++callsCount;
        (bool ok, bytes memory ret) = msg.sender
            .staticcall(abi.encodeWithSelector(CloneHarness.forwardIsValidSignature.selector, msgHash, sig1271));
        // Note: forwardIsValidSignature performs delegatecall (permitted inside staticcall as long as B makes zero state writes).
        require(ok && ret.length == 32, "static callback failed");
        callback1271Result = abi.decode(ret, (bytes4));
    }

    function failAlways() external pure {
        revert ChildFailure();
    }
}

abstract contract CompactModuleFixture is CompactSignatures {
    uint256 internal constant MODE_PQ = 1 << 56;
    uint256 internal constant LOCK = 1 << 57;
    uint256 internal constant ANCHORED = 1 << 60;
    uint256 internal constant NONCE_MAX = 2 ** 40 - 1;

    MockFalconVerifier internal verifier;
    CloneHarness internal account;
    TargetReceiver internal receiver;

    bytes32 internal constant PQ_ROOT = keccak256("sample-pq-root");
    bytes32 internal constant DOMAIN_TAG = keccak256("glaux.compact.falcon512.padded.v1");
    uint32 internal constant SCHEME_EPOCH = 1;

    function setUp() public {
        vm.warp(1_700_000_000);
        verifier = new MockFalconVerifier();
        account = new CloneHarness();
        receiver = new TargetReceiver();

        // Populate realistic 897-byte Falcon-512 public keys on seats 0, 1, 2 (3-seat reserve)
        seatKeys[0] = _fakeKey(0x11, 897);
        seatKeys[1] = _fakeKey(0x22, 897);
        seatKeys[2] = _fakeKey(0x33, 897);
        seatKeys[3] = new bytes(0);

        moduleB = _deployModule(
            address(account),
            PQ_ROOT,
            DOMAIN_TAG,
            address(verifier),
            uint8(0x07), // seats 0, 1, 2 enrolled
            seatKeys
        );

        account.configure(ANCHORED | MODE_PQ, PQ_ROOT, address(moduleB), SCHEME_EPOCH, address(moduleB).codehash);
        vm.deal(address(account), 1 ether);
    }

    function _expectFailure(bytes memory data, bytes4 expected) internal {
        _expectFailureWithLimits(0, gasleft(), data, expected);
    }

    function _expectFailureWithLimits(uint256 value, uint256 gasLimit, bytes memory data, bytes4 expected) internal {
        (bool ok, bytes memory ret) = address(account).call{value: value, gas: gasLimit}(data);
        require(!ok && ret.length == 4 && bytes4(ret) == expected, "wrong revert data");
    }
}

contract CompactModulePoCTest is CompactModuleFixture {
    function test_validTwoOfThreeSpendAndLockLifecycle() public {
        bytes memory calls =
            _singleCallBytes(address(receiver), 0.05 ether, 120_000, abi.encodeCall(TargetReceiver.ping, (hex"cafe")));
        bytes32 callsHash = _expectedSingleCallHash(
            address(receiver), 0.05 ether, 120_000, abi.encodeCall(TargetReceiver.ping, (hex"cafe"))
        );

        uint40 validUntil = uint40(block.timestamp + 600);
        uint64 nonce = 0;
        uint8 seatA = 0;
        uint8 seatB = 2;

        bytes memory payload = _buildSpendCalldata(validUntil, seatA, seatB, nonce, calls, callsHash);
        (bool ok,) = address(account).call(payload);
        assertTrue(ok, "valid spend failed");

        assertEq(receiver.callsCount(), 1, "call count mismatch");
        assertEq(receiver.lastValue(), 0.05 ether, "value mismatch");
        assertTrue(receiver.sawLockSet(), "LOCK was not set during child call");
        assertEq(account.readState(), (ANCHORED | MODE_PQ) + 1, "nonce/lock state mismatch after spend");
    }

    function test_rejectsWrongSeatOrderUnenrolledAndBadLengths() public {
        bytes memory calls = _singleCallBytes(address(receiver), 0, 100_000, "");
        bytes32 callsHash = _expectedSingleCallHash(address(receiver), 0, 100_000, "");
        uint40 validUntil = uint40(block.timestamp + 600);

        // 1. Reversed seat order (2, 0)
        bytes memory badOrder = _buildSpendCalldata(validUntil, 2, 0, 0, calls, callsHash);
        _expectFailure(badOrder, CompactModule.BadAuth.selector);

        // 2. Unenrolled seat 3
        bytes memory badSeat = _buildSpendCalldata(validUntil, 1, 3, 0, calls, callsHash);
        _expectFailure(badSeat, CompactModule.BadAuth.selector);

        // 3. Trailing byte after exact EOF
        bytes memory valid = _buildSpendCalldata(validUntil, 0, 1, 0, calls, callsHash);
        bytes memory withTrailing = abi.encodePacked(valid, hex"aa");
        _expectFailure(withTrailing, CompactCodec.BadEncoding.selector);

        // 4. Positive outer msg.value
        _expectFailureWithLimits(1, gasleft(), valid, CompactModule.BadState.selector);
    }

    function test_rejectsExpiryReplayRootMismatchAndFailedChild() public {
        bytes memory pingData = abi.encodeCall(TargetReceiver.ping, (hex"01"));
        bytes memory calls = _singleCallBytes(address(receiver), 0, 100_000, pingData);
        bytes32 callsHash = _expectedSingleCallHash(address(receiver), 0, 100_000, pingData);

        // 1. Expired timestamp
        uint40 past = uint40(block.timestamp - 1);
        _expectFailure(_buildSpendCalldata(past, 0, 1, 0, calls, callsHash), CompactModule.Expired.selector);

        // 2. Zero validUntil
        _expectFailure(_buildSpendCalldata(0, 0, 1, 0, calls, callsHash), CompactModule.Expired.selector);

        // 3. Valid spend once, replay fails
        uint40 future = uint40(block.timestamp + 300);
        bytes memory once = _buildSpendCalldata(future, 0, 1, 0, calls, callsHash);
        (bool ok,) = address(account).call(once);
        assertTrue(ok, "first spend failed");
        _expectFailure(once, CompactModule.BadAuth.selector);

        // 4. Atomic revert if child call reverts (nonce stays 1)
        bytes memory badChildCalls =
            _singleCallBytes(address(receiver), 0, 100_000, abi.encodeCall(TargetReceiver.failAlways, ()));
        bytes32 badChildHash =
            _expectedSingleCallHash(address(receiver), 0, 100_000, abi.encodeCall(TargetReceiver.failAlways, ()));
        _expectFailure(
            _buildSpendCalldata(future, 0, 1, 1, badChildCalls, badChildHash), TargetReceiver.ChildFailure.selector
        );
        assertEq(account.readState() & NONCE_MAX, 1, "nonce mutated despite child revert");

        // 5. Atomic revert if available gas is below minCallGas EIP-150 threshold
        bytes memory highGasCalls = _singleCallBytes(address(receiver), 0, 500_000, pingData);
        bytes32 highGasHash = _expectedSingleCallHash(address(receiver), 0, 500_000, pingData);
        _expectFailureWithLimits(
            0, 250_000, _buildSpendCalldata(future, 0, 1, 1, highGasCalls, highGasHash), CompactModule.BadState.selector
        );
        assertEq(account.readState() & NONCE_MAX, 1, "nonce mutated despite minCallGas failure");

        // 6. PQ_ROOT_SLOT mismatch fails closed
        account.configure(
            ANCHORED | MODE_PQ, keccak256("other-root"), address(moduleB), SCHEME_EPOCH, address(moduleB).codehash
        );
        _expectFailure(_buildSpendCalldata(future, 0, 1, 1, calls, callsHash), CompactModule.BadConfig.selector);
    }

    function test_erc1271StaticAndLockedCallback() public {
        bytes32 msgHash = keccak256("permit2-witness");
        uint40 validUntil = uint40(block.timestamp + 600);
        bytes memory sig1271 = _build1271Sig(validUntil, 1, 2, msgHash);

        // Direct ERC-1271 check
        assertEqBytes4(account.forwardIsValidSignature(msgHash, sig1271), bytes4(0x1626ba7e), "valid 1271 rejected");

        // Tampered hash fails
        assertEqBytes4(
            account.forwardIsValidSignature(keccak256("other"), sig1271), bytes4(0xffffffff), "tampered hash accepted"
        );

        // Wrong length fails
        assertEqBytes4(account.forwardIsValidSignature(msgHash, hex"1234"), bytes4(0xffffffff), "short 1271 accepted");

        // Mid-spend STATICCALL under LOCK still succeeds
        bytes memory calls = _singleCallBytes(
            address(receiver), 0, 250_000, abi.encodeCall(TargetReceiver.pingWithStaticCallback, (msgHash, sig1271))
        );
        bytes32 callsHash = _expectedSingleCallHash(
            address(receiver), 0, 250_000, abi.encodeCall(TargetReceiver.pingWithStaticCallback, (msgHash, sig1271))
        );
        (bool ok,) = address(account).call(_buildSpendCalldata(validUntil, 0, 2, 0, calls, callsHash));
        assertTrue(ok, "spend with locked static 1271 callback failed");
        assertEqBytes4(receiver.callback1271Result(), bytes4(0x1626ba7e), "locked static 1271 callback rejected");

        // After expiry, ERC-1271 returns 0xffffffff
        vm.warp(uint256(validUntil) + 1);
        assertEqBytes4(account.forwardIsValidSignature(msgHash, sig1271), bytes4(0xffffffff), "expired 1271 accepted");
    }

    function test_validateUserOpRefusesWithZeroPrefund() public {
        PackedUserOperation memory op;
        uint256 balBefore = address(account).balance;
        uint256 res = account.forwardValidateUserOp(op, bytes32(uint256(1)), 0.1 ether);
        assertEq(res, 1, "validateUserOp did not return refusal");
        assertEq(address(account).balance, balBefore, "validateUserOp spent prefund");
    }

    function test_compactSelectorHasNoCoreCollision() public pure {
        bytes4 sel = CompactCodec.SEL_COMPACT_SPEND;
        bytes4[25] memory core = [
            bytes4(keccak256("glaux.spend")),
            bytes4(keccak256("glaux.updateAndSpend")),
            bytes4(keccak256("glaux.config")),
            bytes4(keccak256("glaux.pqCert")),
            bytes4(keccak256("glaux.migra")),
            bytes4(keccak256("glaux.pqSpend")),
            bytes4(keccak256("glaux.pqSetModule")),
            bytes4(keccak256("glaux.publishConfig")),
            bytes4(keccak256("glaux.initialize")),
            bytes4(keccak256("glaux.execute4337WithCallGas")),
            bytes4(keccak256("glaux.upgrade")),
            bytes4(keccak256("glauxCoreUpgradeLayout()")),
            bytes4(keccak256("supportsInterface(bytes4)")),
            bytes4(keccak256("onERC721Received(address,address,uint256,bytes)")),
            bytes4(keccak256("onERC1155Received(address,address,uint256,uint256,bytes)")),
            bytes4(keccak256("onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)")),
            bytes4(keccak256("tokensReceived(address,address,address,uint256,bytes,bytes)")),
            bytes4(
                keccak256(
                    "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)"
                )
            ),
            bytes4(keccak256("isValidSignature(bytes32,bytes)")),
            bytes4(keccak256("decodeValidation(uint8,bytes,bytes,bytes32)")),
            bytes4(keccak256("state()")),
            bytes4(keccak256("module()")),
            bytes4(keccak256("initHash()")),
            bytes4(keccak256("pqRoot()")),
            bytes4(keccak256("isPqMode()"))
        ];
        for (uint256 i; i < core.length; ++i) {
            assertTrue(sel != core[i], "selector collision with Glaux core");
        }
    }
}

contract CompactModulePolicyTest is CompactModuleFixture {
    event log_named_bytes32(string key, bytes32 val);

    function test_policyCommitsToKeyBoundariesAndVerifier() public {
        emit log_named_bytes32("Fixture module runtime hash with immutables", address(moduleB).codehash);
        bytes memory blob = abi.encodePacked(
            hex"00", uint16(897), uint16(897), uint16(897), uint16(0), seatKeys[0], seatKeys[1], seatKeys[2]
        );
        bytes32 keysHash = keccak256(blob);
        assertEq(moduleB.KEYS_HASH(), keysHash, "key table commitment");
        assertEq(moduleB.VERIFIER_CODEHASH(), address(verifier).codehash, "verifier commitment");
        assertEq(
            moduleB.POLICY_HASH(),
            keccak256(abi.encode(uint8(1), address(verifier).codehash, keysHash, uint8(7), DOMAIN_TAG)),
            "policy derivation"
        );
    }

    function test_rejectsDuplicateKeyAndOversizedBlob() public {
        bytes[4] memory keys;
        keys[0] = hex"0102";
        keys[3] = keys[0];
        vm.expectRevert(CompactModule.BadConfig.selector);
        _deployModule(address(account), PQ_ROOT, DOMAIN_TAG, address(verifier), 9, keys);
        keys[3] = new bytes(24_576 - 9 - 2 + 1);
        vm.expectRevert(CompactModule.BadConfig.selector);
        _deployModule(address(account), PQ_ROOT, DOMAIN_TAG, address(verifier), 9, keys);
    }

    function test_maximumSizeBlobDeploysAndReadsLastSeat() public {
        bytes[4] memory keys;
        keys[0] = hex"0102";
        keys[3] = _fakeKey(17, 24_576 - 9 - keys[0].length);
        CompactModule boundary = _deployModule(address(account), PQ_ROOT, DOMAIN_TAG, address(verifier), 9, keys);
        assertEq(keccak256(boundary.readEnrolledKey(3)), keccak256(keys[3]), "last seat boundary");
    }

    function test_rejectsUnrecognizedVerifierSuite() public {
        address candidate = address(0x7003);
        // The adapter advertises suite 3, which is reserved for a future verifier.
        vm.etch(candidate, hex"600360005260206000f3");
        vm.expectRevert(CompactModule.BadConfig.selector);
        _deployModule(address(account), PQ_ROOT, DOMAIN_TAG, candidate, 7, seatKeys);
    }

    function test_verifierAdmissionAndRuntimePin() public {
        address candidate = address(0x7002);
        vm.expectRevert(CompactModule.BadConfig.selector);
        _deployModule(address(account), PQ_ROOT, DOMAIN_TAG, candidate, 7, seatKeys);
        vm.etch(candidate, abi.encodePacked(hex"ef0100", address(verifier)));
        vm.expectRevert(CompactModule.BadConfig.selector);
        _deployModule(address(account), PQ_ROOT, DOMAIN_TAG, candidate, 7, seatKeys);
        uint40 expiry = uint40(block.timestamp + 300);
        bytes memory spend = _buildSpendCalldata(expiry, 0, 1, 0, hex"00", keccak256(""));
        bytes memory sig = _build1271Sig(expiry, 0, 1, PQ_ROOT);
        vm.etch(address(verifier), hex"600160005260206000f3");
        _expectFailure(spend, CompactModule.NoModule.selector);
        assertEqBytes4(account.forwardIsValidSignature(PQ_ROOT, sig), 0xffffffff, "changed verifier");
    }

    function test_messageValidityHorizon() public {
        uint40 expiry = uint40(block.timestamp + moduleB.MAX_ERC1271_VALIDITY());
        assertEqBytes4(
            account.forwardIsValidSignature(PQ_ROOT, _build1271Sig(expiry, 0, 1, PQ_ROOT)),
            0x1626ba7e,
            "inclusive horizon"
        );
        assertEqBytes4(
            account.forwardIsValidSignature(PQ_ROOT, _build1271Sig(expiry + 1, 0, 1, PQ_ROOT)),
            0xffffffff,
            "beyond horizon"
        );
    }
}
