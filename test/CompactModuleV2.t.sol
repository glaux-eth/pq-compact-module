// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    SingletonFixture,
    coreSlot,
    callChecked,
    IEntryPointFixture,
    ROOT,
    NEXT_ROOT,
    EP,
    EXEC,
    AT_BIRTH,
    UPGRADE
} from "./SingletonFixture.sol";
import {CompactDigest} from "../src/lib/CompactDigest.sol";
import {CompactModuleV2} from "../src/CompactModuleV2.sol";
import {CompactKeyRegistry} from "../src/CompactKeyRegistry.sol";
import {CompactCodec} from "../src/lib/CompactCodec.sol";
import {ICompactVerifier} from "../src/verifiers/ICompactVerifier.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import {TestBase} from "./TestBase.sol";

import {reserveIds, reserveKeys, birthDigest, IBirthVerifier, SLH_VERIFIER} from "./SingletonFixture.sol";
import {ReplacementCore} from "./GlauxV050Integration.t.sol";
import {cloneInitCode, NICK, CHECKS} from "./SingletonFixture.sol";

/// @dev The frozen core authenticates the exact reserve votes stubbed here;
/// birth proofs and all compact votes execute the real verifiers.
contract ReserveTransitions is TestBase {
    address private account;
    address private module;

    function bind(address target, address scheme) external {
        account = target;
        module = scheme;
    }

    function _votes(bytes32 h) private returns (bytes memory votes) {
        bytes32[4] memory keys = reserveKeys();
        bytes memory message = abi.encodePacked(CompactDigest.wrapFor(account, h));
        bytes memory sig = new bytes(7856);
        for (uint8 i; i <= 2; i += 2) {
            vm.mockCall(
                SLH_VERIFIER,
                abi.encodeCall(IBirthVerifier.verifyPure, (abi.encodePacked(keys[i]), "", message, sig)),
                abi.encode(true)
            );
            votes = bytes.concat(votes, abi.encodePacked(i, keys[i], sig));
        }
    }

    function install(bool migrate, bytes32 policyHash) external {
        bytes32 h = migrate
            ? keccak256(
                abi.encode(
                    keccak256(
                        "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
                    ),
                    ROOT,
                    module,
                    module.codehash,
                    policyHash
                )
            )
            : keccak256(
                abi.encode(
                    keccak256(
                        "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
                    ),
                    ROOT,
                    uint32(2),
                    module,
                    module.codehash,
                    policyHash
                )
            );
        bytes memory body = abi.encodePacked(uint32(1), reserveIds(), module, module.codehash, policyHash, _votes(h));
        bytes memory data = migrate
            ? abi.encodePacked(bytes4(keccak256("glaux.migra")), hex"00", body)
            : abi.encodePacked(bytes4(keccak256("glaux.pqSetModule")), body);
        callChecked(account, data);
        require(vm.load(account, coreSlot("initPolicy")) == policyHash);
    }

    function upgrade() external {
        address target = address(new ReplacementCore{salt: bytes32("replacement")}());
        bytes32 t = keccak256(
            "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,bytes32 pqRoot,bytes32 curveConfig)"
        );
        bytes memory votes =
            _votes(keccak256(abi.encode(t, target, target.codehash, uint32(17), uint40(5000), ROOT, bytes32(0))));
        callChecked(
            account,
            abi.encodePacked(
                UPGRADE, hex"00", uint32(17), uint40(5000), target, target.codehash, uint32(1), reserveIds(), votes
            )
        );
    }

    function certify() external {
        bytes32 t = keccak256("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
        bytes memory votes = _votes(keccak256(abi.encode(t, ROOT, NEXT_ROOT)));
        callChecked(
            account,
            abi.encodePacked(bytes4(keccak256("glaux.pqCert")), uint8(1), uint32(1), reserveIds(), reserveIds(), votes)
        );
        require(vm.load(account, coreSlot("pqRoot")) == NEXT_ROOT);
    }

    function validateUserOp(PackedUserOperation calldata, bytes32, uint256 missing) external returns (uint256) {
        require(msg.sender == EP);
        (bool paid,) = EP.call{value: missing}("");
        require(paid);
        return 0;
    }

    function rotate(bytes32 policyHash, bytes calldata enrollment) external {
        require(msg.sender == EP);
        if (enrollment.length == 0) {
            this.certify();
        } else {
            this.install(false, policyHash);
            callChecked(account, enrollment);
        }
    }
}

abstract contract SingletonSigning is SingletonFixture {
    function _spendDigests(bool empty, bytes32 root, uint32 epoch) internal view returns (bytes32, bytes32) {
        bytes32 callHash =
            keccak256(abi.encode(CompactCodec.CALL_TYPEHASH, RECIPIENT, uint256(1), uint32(35_000), keccak256("")));
        return CompactDigest.compactSpendPairDigests(
            CompactDigest.SpendParams(
                account,
                root,
                block.chainid,
                epoch,
                address(module),
                address(module).codehash,
                commitment,
                0,
                empty ? type(uint40).max : EXPIRY,
                empty ? keccak256("") : keccak256(abi.encode(callHash)),
                0,
                1
            )
        );
    }

    function _opDigest(bytes32 opHash, uint8 seat) private view returns (bytes32) {
        return CompactDigest.wrapFor(
            account,
            keccak256(
                abi.encode(
                    OP_TYPE,
                    ROOT,
                    block.chainid,
                    uint32(1),
                    module,
                    address(module).codehash,
                    commitment,
                    opHash,
                    EXPIRY,
                    uint8(0),
                    uint8(1),
                    seat
                )
            )
        );
    }

    function _request(string memory label, bytes32 a, bytes32 b) private {
        string memory prefix = string.concat("Singleton ", json.toString(suite()), "/", label);
        emit log_named_bytes32(string.concat(prefix, "/0"), a);
        emit log_named_bytes32(string.concat(prefix, "/1"), b);
    }

    function _requestOp(string memory label, PackedUserOperation memory op) private {
        bytes32 h = entry.getUserOpHash(op);
        _request(label, _opDigest(h, 0), _opDigest(h, 1));
    }

    function test_signingRequests() public {
        (bytes32 a, bytes32 b) = _spendDigests(true, ROOT, 1);
        _request("empty", a, b);
        (a, b) = _spendDigests(false, ROOT, 1);
        _request("spend", a, b);
        (a, b) = _spendDigests(false, NEXT_ROOT, 1);
        _request("renewed", a, b);
        (a, b) = _spendDigests(false, ROOT, 2);
        _request("nextEpoch", a, b);
        (a, b) = CompactDigest.compactMessagePairDigests(
            CompactDigest.MessageParams(
                account,
                ROOT,
                block.chainid,
                1,
                address(module),
                address(module).codehash,
                commitment,
                EXPIRY,
                keccak256("message"),
                0,
                1
            )
        );
        _request("message", a, b);
        bytes32[4] memory ids = reserveIds();
        for (uint8 i; i < 4; ++i) {
            emit log_named_bytes32(
                string.concat("Reserve ", json.toString(suite()), "/", json.toString(i)),
                birthDigest(account, birthSalt, i, ids[i])
            );
        }
        _requestOp("native", _operation(0, false));
        _requestOp("second", _operation(1, false));
        _requestOp("sponsored", _operation(0, true));
    }

    function test_counterfactualSigningRequests() public {
        _requestOp("birthOp", _counterfactualOp());
    }
}

abstract contract SingletonPolicyTests is SingletonFixture {
    function test_OutOfVerifierGas() public {
        _birth("");
        callChecked(account, _enrollData());
        PackedUserOperation memory op = _operation(0, false);
        op.signature = _signatures("native", EXPIRY);
        op.signature[7] = 0;
        bytes memory data = abi.encodeCall(module.validateUserOp, (op, entry.getUserOpHash(op), 1234));
        vm.prank(EP);
        (bool ok, bytes memory reason) = account.call{gas: 400_000}(data);
        require(
            !ok && keccak256(reason) == keccak256(abi.encodeWithSelector(CompactModuleV2.OutOfVerifierGas.selector))
        );
    }

    function test_policyFieldAdmission() public {
        _birth("");
        CompactModuleV2.Policy memory p = policy;
        p.verifierGas -= 1;
        vm.store(account, coreSlot("initPolicy"), _hash(p));
        (bool ok,) = account.call(abi.encodeCall(module.enrollPolicy, (p, blob)));
        require(!ok);
        p = policy;
        p.verifierCodeHash = bytes32("unapproved verifier");
        vm.store(account, coreSlot("initPolicy"), _hash(p));
        (ok,) = account.call(abi.encodeCall(module.enrollPolicy, (p, blob)));
        require(!ok);
        p = policy;
        p.validAfter = p.validUntil + 1;
        vm.store(account, coreSlot("initPolicy"), _hash(p));
        (ok,) = account.call(abi.encodeCall(module.enrollPolicy, (p, blob)));
        require(!ok);
        vm.store(account, coreSlot("initPolicy"), 0);
        (ok,) = account.call(_enrollData());
        require(!ok);
    }

    function test_runtimeIdentity() public {
        assertEq(module.SELF(), address(module), "self");
        assertEq(address(module.REGISTRY()), address(registry), "registry");
        assertEq(module.REGISTRY_CODEHASH(), address(registry).codehash, "registry pin");
        assertEq(module.ENTRYPOINT(), EP, "entrypoint");
        assertEq(
            keccak256(vm.getCode("CompactKeyRegistry")),
            0xaee5769c71a09bc555d1aaef1a89b01a167af299d42f4971b5b2905cda8874a4,
            "registry creation"
        );
        assertEq(
            keccak256(vm.getCode("CompactModuleV2")),
            0xa6f028ece64326d34d140c51845ed2b829e1b17a1909d2ace0f4577bef99136b,
            "module creation"
        );
        assertEq(
            address(registry).codehash,
            0x33b673eb38c25ea378960f0cd397806d24282fe62637e4c7b391f1099565b4a1,
            "registry runtime"
        );
        assertEq(
            address(module).codehash,
            0x73a2ba0797e5412232146e289e1fe501aa800fcee31629d44384eeb819e8e6fb,
            "module runtime"
        );
        assertEq(vm.getCode("CompactKeyRegistry").length, 2182, "registry creation length");
        assertEq(address(registry).code.length, 2154, "registry runtime length");
        assertEq(vm.getCode("CompactModuleV2").length, 14634, "module creation length");
        assertEq(address(module).code.length, 12140, "module runtime length");
        emit log_named_uint("Registry bytes", address(registry).code.length);
        emit log_named_bytes32("Registry hash", address(registry).codehash);
        emit log_named_uint("Module bytes", address(module).code.length);
        emit log_named_bytes32("Module hash", address(module).codehash);
    }

    function test_blobPublication() public {
        address predicted = registry.pointerOf(policy.keysHash);
        require(predicted.code.length == 0);
        (bytes32 hash, address ptr) = registry.publish(blob);
        require(hash == policy.keysHash && ptr == predicted && keccak256(ptr.code) == hash);
        // STATICCALL succeeds only on the already-published path.
        (bool ok, bytes memory result) = address(registry).staticcall(abi.encodeCall(registry.publish, (blob)));
        require(ok && keccak256(result) == keccak256(abi.encode(hash, ptr)));
        bytes memory malformed = blob;
        malformed[0] = 0x01;
        vm.expectRevert(CompactKeyRegistry.BadBlob.selector);
        registry.publish(malformed);
        malformed[0] = 0;
        malformed[1] = 0x02;
        vm.expectRevert(CompactKeyRegistry.BadBlob.selector);
        registry.publish(malformed);
        vm.expectRevert(CompactKeyRegistry.BadBlob.selector);
        registry.publish(bytes.concat(blob, hex"00"));
        bytes memory key = json.parseJsonBytes(_file(suite()), ".vectors[0].hNtt1024");
        vm.expectRevert(CompactKeyRegistry.BadBlob.selector);
        registry.publish(bytes.concat(hex"000400000000000000", key));
        vm.expectRevert(CompactKeyRegistry.BadBlob.selector);
        registry.publish(bytes.concat(hex"000400040000000000", key, key));
    }

    function _assertBirthFrame() private view {
        bytes32[8] memory expected;
        expected[0] = bytes32(uint256(1 << 60 | 1 << 56 | 1));
        expected[1] = bytes32(uint256(uint160(address(module))) | (1 << 160));
        expected[2] = address(module).codehash;
        expected[5] = ROOT;
        expected[7] = commitment;
        _assertFrame(expected, 0);
    }

    function test_atomicBirthPaymentAndReplay() public {
        bytes memory trailing = _trailing(false);
        _birth(trailing);
        _assertBirthFrame();
        require(RECIPIENT.balance == 1 && uint40(uint256(vm.load(account, coreSlot("state")))) == 1);
        (bool again,) = account.call(trailing);
        require(!again);
        (again,) = account.call(_spendData("spend"));
        require(!again && RECIPIENT.balance == 1);
    }

    function test_sentinelBirthAndRollback() public {
        registry.publish(blob);
        bytes memory invalid = bytes.concat(_trailing(true), hex"00");
        (bool ok,) = address(factory).call(_birthWire(invalid));
        require(!ok && account.code.length == 0);
        vm.warp(uint256(type(uint40).max) + 1);
        _birth(_trailing(true));
        _assertBirthFrame();
        require(uint40(uint256(vm.load(account, coreSlot("state")))) == 1);
    }

    function test_nonemptySentinelRejected() public {
        _birth("");
        callChecked(account, _enrollData());
        bytes memory data =
            bytes.concat(CompactCodec.SEL_COMPACT_SPEND, _signatures("empty", type(uint40).max), _payment());
        (bool ok, bytes memory err) = account.call(data);
        require(!ok && bytes4(err) == CompactModuleV2.BadState.selector);
        require(uint40(uint256(vm.load(account, coreSlot("state")))) == 0);
    }

    function test_enrollValueAndDuplicateRejected() public {
        _birth("");
        bytes memory data = _enrollData();
        bytes32[8] memory frame = _snapshot();
        (bool ok,) = account.call{value: 1}(data);
        require(!ok && registry.pointerOf(policy.keysHash).code.length == 0);
        callChecked(account, data);
        emit log_named_uint("Enroll", vm.lastCallGas().gasTotalUsed);
        _assertFrame(frame, 0);
        (ok,) = account.call(data);
        require(!ok);
    }

    function test_directSpendAndStaticRelay() public {
        _birth("");
        callChecked(account, _enrollData());
        bytes32[8] memory frame = _snapshot();
        bytes memory data =
            abi.encodeCall(module.isValidSignature, (keccak256("message"), _signatures("message", EXPIRY)));
        (bool ok, bytes memory ret) = account.staticcall(data);
        require(ok && abi.decode(ret, (bytes4)) == module.isValidSignature.selector);
        (ok, ret) = account.staticcall(abi.encodePacked(data, address(0xcafe)));
        emit log_named_uint("Static relay", vm.lastCallGas().gasTotalUsed);
        require(ok && abi.decode(ret, (bytes4)) == module.isValidSignature.selector);
        vm.prank(CHECKS);
        (ok, ret) = account.staticcall(data);
        require(ok && abi.decode(ret, (bytes4)) == module.isValidSignature.selector, "raw delegated ERC-1271");
        _assertFrame(frame, 0);
        callChecked(account, _spendData("spend"));
        emit log_named_uint("Direct spend", vm.lastCallGas().gasTotalUsed);
        _assertFrame(frame, 1);
        require(RECIPIENT.balance == 1);
    }
}

abstract contract SingletonTransitionTests is SingletonFixture {
    function _migrate() internal returns (ReserveTransitions core) {
        core = ReserveTransitions(_deployArtifact("ReserveTransitions"));
        require(address(bytes20(callChecked(NICK, abi.encodePacked(birthSalt, cloneInitCode())))) == account);
        vm.store(account, coreSlot("state"), bytes32(uint256(1 << 60 | 1 << 58 | 3 << 40)));
        vm.store(account, coreSlot("pqRoot"), ROOT);
        core.bind(account, address(module));
        core.install(true, commitment);
        require(vm.load(account, coreSlot("pqRoot")) == ROOT);
    }

    function test_migratedStaticRelay() public {
        _migrate();
        callChecked(account, _enrollData());
        bytes32[8] memory frame = _snapshot();
        bytes memory data =
            abi.encodeCall(module.isValidSignature, (keccak256("message"), _signatures("message", EXPIRY)));
        (bool ok, bytes memory result) = account.staticcall(data);
        require(ok && abi.decode(result, (bytes4)) == module.isValidSignature.selector);
        _assertFrame(frame, 0);
    }

    function test_newRootRetainsKeys() public {
        ReserveTransitions core = _migrate();
        callChecked(account, _enrollData());
        core.certify();
        (bool ok, bytes memory err) = account.call(_spendData("spend"));
        require(!ok && bytes4(err) == CompactModuleV2.BadSignature.selector);
        callChecked(account, _spendData("renewed"));
        require(RECIPIENT.balance == 1);
    }

    function test_nextEpochUsesOnlyCommittedRecord() public {
        ReserveTransitions core = _migrate();
        // Seed unrelated and incomplete records as fixture state for recovery.
        bytes32 unrelated = keccak256(abi.encode("glaux.compact.policy.v2", true, uint32(2), bytes32("other policy")));
        vm.store(account, unrelated, bytes32(uint256(1)));
        bytes32 expected = keccak256(abi.encode("glaux.compact.policy.v2", true, uint32(2), commitment));
        vm.store(account, expected, bytes32(uint256(42)));
        core.install(false, commitment);
        _assertBirthRejected(_trailing(true));
        (bool ok,) = account.call(_spendData("nextEpoch"));
        require(!ok);
        callChecked(account, _enrollData());
        callChecked(account, _spendData("nextEpoch"));
        require(RECIPIENT.balance == 1 && vm.load(account, unrelated) == bytes32(uint256(1)));
    }

    function _assertBirthRejected(bytes memory data) private {
        (bool ok, bytes memory reason) = account.call(data);
        require(!ok && keccak256(reason) == keccak256(abi.encodeWithSelector(CompactModuleV2.BadState.selector)));
    }

    function _upgraded(bool enrollFirst) private {
        ReserveTransitions core = _migrate();
        if (enrollFirst) callChecked(account, _enrollData());
        core.upgrade();
        bytes32[8] memory frame = _snapshot();
        if (!enrollFirst) {
            _assertBirthRejected(abi.encodePacked(UPGRADE, hex"01", _trailing(true)));
            callChecked(account, abi.encodePacked(UPGRADE, hex"01", _enrollData()));
        }
        _assertFrame(frame, 0);
        callChecked(account, abi.encodePacked(UPGRADE, hex"01", _spendData("spend")));
        _assertFrame(frame, 1);
        require(RECIPIENT.balance == 1);
    }

    function test_upgradePreservesPolicy() public {
        _upgraded(true);
    }

    function test_enrollAfterUpgrade() public {
        _upgraded(false);
    }
}

contract OperationMeter is TestBase {
    function validateAndExecute(address account, PackedUserOperation calldata op, bytes32 opHash)
        external
        returns (uint256 validationGas, uint256 execGas)
    {
        vm.prank(EP);
        uint256 validity = CompactModuleV2(payable(account)).validateUserOp(op, opHash, 1);
        require(validity == uint256(5000) << 160 | uint256(500) << 208, "validity window");
        validationGas = vm.lastCallGas().gasTotalUsed;
        vm.prank(EP);
        callChecked(account, op.callData);
        execGas = vm.lastCallGas().gasTotalUsed;
        vm.prank(EP);
        (bool replay,) = account.call(op.callData);
        require(!replay, "ticket consumed");
    }
}

interface IEventRecorder {
    function expectEmit(bool, bool, bool, bool, address) external;
}

abstract contract SingletonOperationTests is SingletonFixture {
    event UserOperationRevertReason(
        bytes32 indexed userOpHash, address indexed sender, uint256 nonce, bytes revertReason
    );

    function _handle(PackedUserOperation[] memory ops) private {
        entry.handleOps(ops, payable(address(0xbaba)));
    }

    function _single(bool sponsored) private returns (PackedUserOperation[] memory ops) {
        _birth("");
        callChecked(account, _enrollData());
        ops = new PackedUserOperation[](1);
        ops[0] = _operation(0, sponsored);
        ops[0].signature = _signatures(sponsored ? "sponsored" : "native", EXPIRY);
    }

    function test_validateAndExecuteFrames() public {
        PackedUserOperation[] memory ops = _single(false);
        bytes32[8] memory frame = _snapshot();
        OperationMeter meter = new OperationMeter{salt: bytes32("meter")}();
        (uint256 validationGas, uint256 execGas) =
            meter.validateAndExecute(account, ops[0], entry.getUserOpHash(ops[0]));
        emit log_named_uint("Validation frame", validationGas);
        emit log_named_uint("Execution frame", execGas);
        _assertFrame(frame, 0);
        require(RECIPIENT.balance == 1);
    }

    function test_dummyHandleOpsReachesSignatureVerdict() public {
        PackedUserOperation[] memory ops = _single(false);
        ops[0].signature[7] = 0;
        (bool ok, bytes memory reason) = EP.call(abi.encodeCall(entry.handleOps, (ops, payable(address(0xbaba)))));
        require(
            !ok
                && keccak256(reason)
                    == keccak256(abi.encodeWithSignature("FailedOp(uint256,string)", 0, "AA24 signature error"))
        );
    }

    function test_nativePrefundAndExec() public {
        PackedUserOperation[] memory ops = _single(false);
        bytes32[8] memory frame = _snapshot();
        uint256 beforeBalance = account.balance;
        _handle(ops);
        emit log_named_uint("Native handleOps", vm.lastCallGas().gasTotalUsed);
        require(RECIPIENT.balance == 1 && account.balance < beforeBalance - 1 && entry.getNonce(account, 0) == 1);
        _assertFrame(frame, 0);
        vm.prank(EP);
        (bool again,) = account.call(ops[0].callData);
        require(!again);
    }

    function test_tokenPaymasterAndExec() public {
        PackedUserOperation[] memory ops = _single(true);
        entry.depositTo{value: 1 ether}(address(paymaster));
        token.mint(account, 1 ether);
        vm.prank(account);
        token.approve(address(paymaster), 1 ether);
        uint256 beforeBalance = account.balance;
        _handle(ops);
        require(RECIPIENT.balance == 1 && account.balance == beforeBalance - 1);
        require(token.balanceOf(address(paymaster)) != 0 && entry.balanceOf(address(paymaster)) < 1 ether);
    }

    function test_dummyPrefundChecksBothSeats() public {
        PackedUserOperation[] memory ops = _single(false);
        PackedUserOperation memory op = ops[0];
        bytes32 h = entry.getUserOpHash(op);
        // Corrupt the first vote while retaining a valid second seat.
        op.signature[7] = 0;
        bytes memory data = abi.encodeCall(module.validateUserOp, (op, h, 1234));
        address verifier = policy.verifier;
        vm.expectCall(verifier, abi.encodePacked(ICompactVerifier.verify.selector), 2);
        bytes32[8] memory frame = _snapshot();
        // Only the EntryPoint recognized by the frozen core can reach module validation.
        vm.prank(module.ENTRYPOINT());
        bytes memory ret = callChecked(account, data);
        require(abi.decode(ret, (uint256)) == 1 && entry.balanceOf(account) == 1234);
        _assertFrame(frame, 0);
        (bool ok, bytes memory untrustedResult) = account.call(data);
        require(ok && abi.decode(untrustedResult, (uint256)) == 1);
        (ok,) = address(module).call(data);
        require(!ok);
    }

    function test_validateIgnoresMalformedBatchAndCommitmentMismatch() public {
        PackedUserOperation[] memory ops = _single(false);
        PackedUserOperation memory op = ops[0];
        bytes32 h = entry.getUserOpHash(op);
        bytes memory raw = op.callData;
        op.callData = bytes.concat(raw, hex"00");
        vm.prank(EP);
        require(CompactModuleV2(payable(account)).validateUserOp(op, h, 0) == 1);
        op.callData = raw;
        bytes32 slot = keccak256(abi.encode("glaux.compact.policy.v2", true, uint32(1), commitment));
        vm.store(account, bytes32(uint256(slot) + 4), keccak256("changed tag"));
        vm.prank(EP);
        require(CompactModuleV2(payable(account)).validateUserOp(op, h, 0) == 1);
        require(
            CompactModuleV2(payable(account)).isValidSignature(keccak256("message"), _signatures("message", EXPIRY))
                == 0xffffffff
        );
        (bool ok,) = account.call(_spendData("spend"));
        require(!ok);
    }

    function _race(bool epoch) private {
        PackedUserOperation[] memory single = _single(false);
        ReserveTransitions first = ReserveTransitions(_deployArtifact("ReserveTransitions"));
        first.bind(account, address(module));
        vm.deal(address(first), 1 ether);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[1] = single[0];
        ops[0] = _operation(0, false);
        ops[0].sender = address(first);
        ops[0].callData = abi.encodeCall(first.rotate, (commitment, epoch ? _enrollData() : bytes("")));
        bytes32 secondHash = entry.getUserOpHash(ops[1]);
        IEventRecorder(address(vm)).expectEmit(true, true, false, true, EP);
        emit UserOperationRevertReason(
            secondHash, account, 0, abi.encodeWithSelector(CompactModuleV2.BadState.selector)
        );
        _handle(ops);
        require(entry.getNonce(address(first), 0) == 1 && entry.getNonce(account, 0) == 1);
        if (epoch) require(uint256(vm.load(account, coreSlot("module"))) >> 160 == 2);
        else require(vm.load(account, coreSlot("pqRoot")) == NEXT_ROOT);
        require(RECIPIENT.balance == 0);
    }

    function test_bundleRootChange() public {
        _race(false);
    }

    function test_bundleEpochChange() public {
        _race(true);
    }

    function test_fourSeatBirthAndTwoOpsUnderGasCap() public {
        registry.publish(blob);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _counterfactualOp();
        ops[0].signature = _signatures("birthOp", EXPIRY);
        ops[1] = _operation(1, false);
        ops[1].signature = _signatures("second", EXPIRY);
        bytes memory payload = abi.encodeCall(entry.handleOps, (ops, payable(address(0xbaba))));
        uint256 intrinsic = 21_000;
        for (uint256 i; i < payload.length; ++i) {
            intrinsic += payload[i] == 0 ? 4 : 16;
        }
        (bool ok, bytes memory err) = EP.call{gas: (1 << 24) - intrinsic}(payload);
        if (!ok) assembly ("memory-safe") { revert(add(err, 32), mload(err)) }
        uint256 charged = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("Four-seat birth and two UserOps", charged);
        require(charged < 1 << 24 && entry.getNonce(account, 0) == 2 && RECIPIENT.balance == 2);
        require(uint40(uint256(vm.load(account, coreSlot("state")))) == 1);
    }
}

contract ShakeSingletonSigning is SingletonSigning {
    function suite() internal pure override returns (uint8) {
        return 1;
    }
}

contract KeccakSingletonSigning is SingletonSigning {
    function suite() internal pure override returns (uint8) {
        return 2;
    }
}

contract ShakeSingletonPolicyTests is SingletonPolicyTests {
    function suite() internal pure override returns (uint8) {
        return 1;
    }
}

contract KeccakSingletonPolicyTests is SingletonPolicyTests {
    function suite() internal pure override returns (uint8) {
        return 2;
    }
}

contract ShakeSingletonOperationTests is SingletonOperationTests {
    function suite() internal pure override returns (uint8) {
        return 1;
    }
}

contract KeccakSingletonOperationTests is SingletonOperationTests {
    function suite() internal pure override returns (uint8) {
        return 2;
    }
}

contract ShakeSingletonTransitions is SingletonTransitionTests {
    function suite() internal pure override returns (uint8) {
        return 1;
    }
}

contract KeccakSingletonTransitions is SingletonTransitionTests {
    function suite() internal pure override returns (uint8) {
        return 2;
    }
}

interface ICoreChecks {
    function classify(uint256 length, bytes32 prefix, bytes32 reserved, bytes calldata body)
        external
        pure
        returns (uint256);
}

contract SingletonSelectorsTest is SingletonFixture {
    function suite() internal pure override returns (uint8) {
        return 2;
    }

    function test_moduleSelectorsDisjointFromCore() public pure {
        bytes4[4] memory selectors =
            [CompactCodec.SEL_COMPACT_SPEND, AT_BIRTH, EXEC, CompactModuleV2.enrollPolicy.selector];
        string[35] memory names = [
            "glaux.spend",
            "glaux.updateAndSpend",
            "glaux.config",
            "glaux.pqCert",
            "glaux.migra",
            "glaux.pqSpend",
            "glaux.pqSetModule",
            "glaux.publishConfig",
            "glaux.initialize",
            "glaux.execute4337WithCallGas",
            "glaux.upgrade",
            "glauxCoreUpgradeLayout()",
            "decodeValidation(uint8,bytes,bytes,bytes32)",
            "initHash()",
            "isPqMode()",
            "isValidSignature(bytes32,bytes)",
            "module()",
            "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)",
            "onERC1155Received(address,address,uint256,uint256,bytes)",
            "onERC721Received(address,address,uint256,bytes)",
            "pqRoot()",
            "state()",
            "supportsInterface(bytes4)",
            "tokensReceived(address,address,address,uint256,bytes,bytes)",
            "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)",
            "installModule(uint256,address,bytes)",
            "uninstallModule(uint256,address,bytes)",
            "isModuleInstalled(uint256,address,bytes)",
            "execute(bytes32,bytes)",
            "executeFromExecutor(bytes32,bytes)",
            "accountId()",
            "supportsModule(uint256)",
            "supportsExecutionMode(bytes32)",
            "executeUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)",
            "initPolicyHash()"
        ];
        for (uint256 i; i < selectors.length; ++i) {
            // The frozen core's classifier rejects isCompactSelector and native ABI matches.
            require(ICoreChecks(CHECKS).classify(4, selectors[i], 0, "") == 1, "reserved core selector");
            require(uint32(selectors[i]) > 3);
            for (uint256 j; j < i; ++j) {
                require(selectors[i] != selectors[j]);
            }
            for (uint256 j; j < names.length; ++j) {
                require(selectors[i] != bytes4(keccak256(bytes(names[j]))));
            }
        }
    }
}

contract HardforkTest is TestBase {
    function test_P256Precompile() public view {
        // The core's known-answer vector for EIP-7951, encoded as h, r, s, qx, qy.
        (bool ok, bytes memory result) = address(0x100)
            .staticcall(
                hex"547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e"
                hex"56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb"
                hex"1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d"
                hex"c9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6"
                hex"0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f"
            );
        string memory config = vm.envOr("FOUNDRY_CONFIG", string(""));
        bool osaka = vm.indexOf(config, "foundry.osaka.toml") != type(uint256).max
            || keccak256(bytes(vm.envOr("FOUNDRY_PROFILE", string("")))) == keccak256("osaka");
        require(ok);
        if (osaka) require(result.length == 32 && abi.decode(result, (uint256)) == 1, "Osaka P256VERIFY");
        else require(result.length == 0, "Prague precompile must be absent");
    }
}

interface IDebugRecorder {
    struct Step {
        uint256[] stack;
        bytes memoryInput;
        uint8 opcode;
        uint64 depth;
        bool isOutOfGas;
        address contractAddr;
    }
    function startDebugTraceRecording() external;
    function stopAndReturnDebugTraceRecording() external returns (Step[] memory);
    function pauseGasMetering() external;
    function resumeGasMetering() external;
}

contract SingletonOpcodeTests is SingletonFixture {
    error InvalidGasSequence(bool deployment, address accountContext, uint256 step, uint8 nextOpcode);

    function suite() internal pure override returns (uint8) {
        return 2;
    }

    function test_FactoryAndValidateOpcodes() public {
        registry.publish(blob);
        // Keep the trace limited to deployment and dispatch. The separate KAT tests
        // exercise the verifier bodies. Both pinned implementations are pure.
        vm.mockCall(policy.verifier, abi.encodePacked(ICompactVerifier.verify.selector), abi.encode(true));
        bytes memory data = _birthWire(_trailing(true));
        vm.mockCall(SLH_VERIFIER, abi.encodePacked(IBirthVerifier.verifyPure.selector), abi.encode(true));
        IDebugRecorder trace = IDebugRecorder(address(vm));
        trace.startDebugTraceRecording();
        bytes memory deployed = callChecked(factory, data);
        trace.pauseGasMetering();
        IDebugRecorder.Step[] memory deployment = trace.stopAndReturnDebugTraceRecording();
        trace.resumeGasMetering();
        require(abi.decode(deployed, (address)) == account);

        PackedUserOperation memory op = _operation(0, false);
        op.signature = _signatures("native", EXPIRY);
        bytes32 hash = entry.getUserOpHash(op);
        // Only the core's hard-coded EntryPoint can forward validation to the module.
        vm.prank(module.ENTRYPOINT());
        trace.startDebugTraceRecording();
        uint256 validity = CompactModuleV2(payable(account)).validateUserOp(op, hash, 1);
        trace.pauseGasMetering();
        _checkOpcodes(trace.stopAndReturnDebugTraceRecording(), 0);
        require(validity == uint256(EXPIRY) << 160 | uint256(policy.validAfter) << 208);
        _checkOpcodes(deployment, 1);
        trace.resumeGasMetering();
    }

    function _checkOpcodes(IDebugRecorder.Step[] memory steps, uint256 expectedCreates) private view {
        uint256 creates;
        bool sawAccount;
        for (uint256 i; i < steps.length; ++i) {
            IDebugRecorder.Step memory step = steps[i];
            if (step.contractAddr == address(this)) continue;
            if (step.contractAddr == account) sawAccount = true;
            uint8 op = step.opcode;
            require(
                op != 0x31 && op != 0x32 && op != 0x3a && (op < 0x40 || op > 0x4a || op == 0x46) && op != 0xf0
                    && op != 0xff,
                "forbidden validation opcode"
            );
            if (op == 0x5a) {
                uint8 next = i + 1 < steps.length && steps[i + 1].depth == step.depth ? steps[i + 1].opcode : 0;
                if (next != 0xf1 && next != 0xf2 && next != 0xf4 && next != 0xfa) {
                    revert InvalidGasSequence(expectedCreates == 1, step.contractAddr, i, next);
                }
            }
            if (op == 0xf5) ++creates;
        }
        require(sawAccount && creates == expectedCreates, "unexpected validation frame");
    }
}
