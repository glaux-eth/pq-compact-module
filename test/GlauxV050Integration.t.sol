// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {CompactSignatures} from "./CompactSignatures.sol";
import {MockFalconVerifier} from "./CompactModulePoC.t.sol";
import {CompactModule} from "../src/CompactModule.sol";

interface ISlhVerifier {
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool);
}

contract ReplacementCore {
    function glauxCoreUpgradeLayout() external pure returns (bytes32) {
        return keccak256("glaux.coreUpgrade.layout.v1");
    }

    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}

/// @dev Uses the frozen v0.5.0 build's actual Account, Cold, Checks and clone runtime.
/// The initial anchored reserve is seeded. Only SLH verdicts for the exact two test votes are mocked.
abstract contract GlauxV050Fixture is CompactSignatures {
    /// @dev Repo-relative, gitignored copy of the frozen v0.5.0 core build's `out/`.
    /// The initcode hash lock in setUp rejects any artifact that is not the frozen build.
    string internal constant CORE_OUT = "glaux-core-out/";
    address internal constant P256 = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant CHECKS = 0x7eeb55A568A267465A1744B24c2B7C78c388bE7C;
    address internal constant COLD = 0xF787C1aA21a75352B7F72Dba97bDbD3811db4a80;

    bytes4 internal constant MIGRA = bytes4(keccak256("glaux.migra"));
    bytes4 internal constant SET_MODULE = bytes4(keccak256("glaux.pqSetModule"));
    bytes4 internal constant UPGRADE = bytes4(keccak256("glaux.upgrade"));
    bytes32 internal constant PK0 = bytes32("reserve seat 0");
    bytes32 internal constant PK2 = bytes32("reserve seat 2");
    uint256 internal constant INITIAL = (0x1234 << 64) | (1 << 60) | (1 << 58) | (3 << 40) | 9;
    uint40 internal constant EXPIRY = 5000;
    address internal account;
    bytes32 internal root;

    function setUp() public virtual {
        _setUpAccount();
        seatKeys[0] = _fakeKey(1, 897);
        seatKeys[1] = _fakeKey(2, 897);
        moduleB = _deployModule(account, root, keccak256("compact-test"), _verifier(), 3, seatKeys);
    }

    function _setUpAccount() internal {
        vm.warp(1000);
        vm.etch(P256, vm.getDeployedCode(_artifact("P256Verifier")));
        vm.etch(SLH, vm.getDeployedCode(_artifact("GlauxSlhVerifier")));
        _constructAt(CHECKS, "GlauxChecks", abi.encode(P256, SLH));
        _constructAt(COLD, "GlauxCold", abi.encode(P256, CHECKS));
        // The real constructors enforce the frozen verifier, checks, and cold runtime hashes.
        bytes memory init = vm.getCode(_artifact("GlauxAccount"));
        assertEq(
            keccak256(init), 0xa93763d76b53a67cfe6951e08b9bf76d79ad682d04b6627e55aaf9867a849aae, "account initcode lock"
        );
        address implementation = _create(bytes.concat(init, abi.encode(P256, COLD, CHECKS)));
        account = _create(
            abi.encodePacked(
                hex"3d603480600a3d3981f33615603257363d3d373d3d3d363d73",
                implementation,
                hex"5af43d82803e903d91603057fd5bf35b00"
            )
        );
        root = keccak256(abi.encodePacked(hex"12", _opening()));
        vm.store(account, _slot("state"), bytes32(INITIAL));
        vm.store(account, _slot("pqRoot"), root);
        vm.store(account, _slot("published"), bytes32(uint256(1 << 48)));
    }

    function _verifier() internal virtual returns (address) {
        return address(new MockFalconVerifier());
    }

    function _artifact(string memory name) internal pure returns (string memory) {
        return string.concat(CORE_OUT, name, ".sol/", name, ".json");
    }

    function _constructAt(address target, string memory name, bytes memory args) internal {
        vm.etch(target, bytes.concat(vm.getCode(_artifact(name)), args));
        (bool ok, bytes memory runtime) = target.call("");
        require(ok && runtime.length != 0, "core fixture constructor");
        vm.etch(target, runtime);
    }

    uint256 private _createSalt;

    function _create(bytes memory init) internal returns (address deployed) {
        uint256 salt = ++_createSalt;
        assembly ("memory-safe") { deployed := create2(0, add(init, 32), mload(init), salt) }
        require(deployed != address(0), "fixture deployment");
    }

    function _slot(string memory suffix) internal pure returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encodePacked("glaux.account.", suffix))) - 1);
    }

    function _opening() internal pure returns (bytes memory) {
        return abi.encodePacked(
            uint32(1), keccak256(abi.encodePacked(PK0)), bytes32(0), keccak256(abi.encodePacked(PK2)), bytes32(0)
        );
    }

    function _votes(bytes32 structHash) internal returns (bytes memory) {
        bytes memory sig = new bytes(7856);
        bytes memory message = abi.encodePacked(keccak256(abi.encodePacked(hex"1900", account, structHash)));
        vm.mockCall(
            SLH, abi.encodeCall(ISlhVerifier.verifyPure, (abi.encodePacked(PK0), "", message, sig)), abi.encode(true)
        );
        vm.mockCall(
            SLH, abi.encodeCall(ISlhVerifier.verifyPure, (abi.encodePacked(PK2), "", message, sig)), abi.encode(true)
        );
        return abi.encodePacked(uint8(0), PK0, sig, uint8(2), PK2, sig);
    }

    function _callAccount(bytes memory payload) internal {
        (bool ok, bytes memory result) = account.call(payload);
        if (!ok) assembly ("memory-safe") { revert(add(result, 32), mload(result)) }
    }

    function _migra() internal {
        address b = address(moduleB);
        bytes32 typeHash = keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)");
        bytes memory votes = _votes(keccak256(abi.encode(typeHash, root, b, b.codehash)));
        _callAccount(abi.encodePacked(MIGRA, uint8(0), _opening(), b, b.codehash, votes));
    }

    function _setModule(address target, uint32 epoch) internal {
        bytes32 hash = target == address(0) ? bytes32(0) : target.codehash;
        bytes32 typeHash =
            keccak256("GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)");
        bytes memory votes = _votes(keccak256(abi.encode(typeHash, root, epoch, target, hash)));
        _callAccount(abi.encodePacked(SET_MODULE, _opening(), target, hash, votes));
    }

    function _upgrade(address target) internal {
        bytes32 typeHash = keccak256(
            "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,bytes32 pqRoot,bytes32 curveConfig)"
        );
        bytes memory votes =
            _votes(keccak256(abi.encode(typeHash, target, target.codehash, uint32(17), EXPIRY, root, bytes32(0))));
        _callAccount(abi.encodePacked(UPGRADE, hex"00", uint32(17), EXPIRY, target, target.codehash, _opening(), votes));
    }

    function _frame() internal view returns (bytes32[7] memory) {
        return [
            vm.load(account, _slot("state")),
            vm.load(account, _slot("module")),
            vm.load(account, _slot("moduleHash")),
            vm.load(account, _slot("pqScheme")),
            vm.load(account, _slot("pqSchemeHash")),
            vm.load(account, _slot("pqRoot")),
            vm.load(account, _slot("published"))
        ];
    }

    function _spend(bytes memory prefix, uint64 nonce) internal {
        bytes32[7] memory expected = _frame();
        expected[0] = bytes32(uint256(expected[0]) + 1);
        _callAccount(bytes.concat(prefix, _buildSpendCalldata(EXPIRY, 0, 1, nonce, hex"00", keccak256(""))));
        assertEq(keccak256(abi.encode(_frame())), keccak256(abi.encode(expected)), "seven-word spend frame");
    }

    function _validate(bytes memory sig, bytes4 expected) internal view {
        bytes32[7] memory beforeFrame = _frame();
        (bool ok, bytes memory data) = account.staticcall(abi.encodeCall(CompactModule.isValidSignature, (root, sig)));
        require(ok && data.length == 32 && abi.decode(data, (bytes4)) == expected, "static relay verdict");
        assertEq(keccak256(abi.encode(_frame())), keccak256(abi.encode(beforeFrame)), "seven-word relay frame");
    }
}

contract GlauxV050IntegrationTest is GlauxV050Fixture {
    function test_migraUpgradeAndPreservedSchemeSpend() public {
        _migra();
        _spend("", 9);
        bytes memory sig = _build1271Sig(EXPIRY, 0, 1, root);
        _validate(sig, 0x1626ba7e);
        address replacement = address(new ReplacementCore());
        _upgrade(replacement);
        bytes32[7] memory frame = _frame();
        assertEq(frame[0], bytes32((INITIAL + 1) | (1 << 56) | (1 << 59)), "upgraded PQ state");
        assertEq(frame[1], bytes32(uint256(uint160(replacement)) | (17 << 160)), "core epoch");
        assertEq(frame[2], replacement.codehash, "core hash");
        assertEq(frame[3], bytes32(uint256(uint160(address(moduleB))) | (1 << 160)), "preserved scheme epoch");
        assertEq(frame[4], address(moduleB).codehash, "scheme hash");
        _spend(abi.encodePacked(UPGRADE, hex"01"), 10);
        vm.expectCall(replacement, abi.encodeCall(CompactModule.isValidSignature, (root, sig)), 1);
        _validate(sig, 0xffffffff);
    }

    function test_staticRelayDuringLockedSpend() public {
        _migra();
        bytes memory sig = _build1271Sig(EXPIRY, 0, 1, root);
        bytes memory data = abi.encodeCall(this.checkLockedSignature, (sig));
        bytes memory calls = _singleCallBytes(address(this), 0, 400_000, data);
        bytes32 callsHash = _expectedSingleCallHash(address(this), 0, 400_000, data);
        vm.expectCall(
            CHECKS,
            abi.encodeWithSignature(
                "relaySignature(bytes)", abi.encodeCall(CompactModule.isValidSignature, (root, sig))
            ),
            1
        );
        bytes32[7] memory expected = _frame();
        expected[0] = bytes32(uint256(expected[0]) + 1);
        _callAccount(_buildSpendCalldata(EXPIRY, 0, 1, 9, calls, callsHash));
        assertEq(keccak256(abi.encode(_frame())), keccak256(abi.encode(expected)), "seven-word callback frame");
    }

    function checkLockedSignature(bytes calldata sig) external view {
        require(msg.sender == account && uint256(vm.load(account, _slot("state"))) & (1 << 57) != 0, "locked callback");
        _validate(sig, 0x1626ba7e);
    }

    function test_removeAndReinstallRevokesAtUnchangedNonce() public {
        _migra();
        bytes memory sig = _build1271Sig(EXPIRY, 0, 1, root);
        bytes memory spend = _buildSpendCalldata(EXPIRY, 0, 1, 9, hex"00", keccak256(""));
        _validate(sig, 0x1626ba7e);
        _setModule(address(0), 2);
        _validate(sig, 0xffffffff);
        _setModule(address(moduleB), 3);
        _validate(sig, 0xffffffff);
        (bool ok, bytes memory ret) = account.call(spend);
        require(!ok && ret.length == 4 && bytes4(ret) == CompactModule.BadAuth.selector, "old epoch spend");
        signingEpoch = 3;
        _validate(_build1271Sig(EXPIRY, 0, 1, root), 0x1626ba7e);
        _spend("", 9);
    }
}
