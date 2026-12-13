// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxV050Fixture} from "./GlauxV050Integration.t.sol";
import {TestBase} from "./TestBase.sol";
import {CompactCodec} from "../src/lib/CompactCodec.sol";
import {CompactModule} from "../src/CompactModule.sol";
import {ICompactVerifier} from "../src/verifiers/ICompactVerifier.sol";

/// @dev Measure a nested EVM frame so isolated Osaka transactions exclude intrinsic gas and the calldata floor.
contract GasFrameMeter is TestBase {
    function spend(address account, bytes calldata data) external returns (uint256 used) {
        (bool ok,) = account.call(data);
        require(ok, "metered spend failed");
        return vm.lastCallGas().gasTotalUsed;
    }

    function validate(address account, bytes calldata data) external view returns (uint256 used) {
        (bool ok, bytes memory result) = account.staticcall(data);
        require(ok && abi.decode(result, (bytes4)) == 0x1626ba7e, "metered signature failed");
        return vm.lastCallGas().gasTotalUsed;
    }
}

contract GasReportTest is GlauxV050Fixture {
    // PUSH1 1, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN costs exactly 18 gas on fresh memory.
    address private constant STUB = address(0xfa1c00);
    uint256 private constant TWO_VERIFICATIONS = 36;
    GasFrameMeter private meter;
    event log_named_uint(string key, uint256 val);

    function _verifier() internal override returns (address) {
        vm.etch(STUB, hex"600160005260206000f3");
        return STUB;
    }

    function setUp() public override {
        super.setUp();
        _migra();
        meter = new GasFrameMeter();
    }

    function test_spendAndCalldata() public {
        bytes memory calls = _singleCallBytes(address(0xda7a), 0, 30_000, hex"01");
        bytes memory sig = new bytes(666);
        bytes memory payload =
            abi.encodePacked(CompactCodec.SEL_COMPACT_SPEND, EXPIRY, uint8(0), uint8(1), sig, sig, calls);
        assertEq(calls.length, 30, "single call encoding");
        assertEq(payload.length, 1343 + calls.length, "spend calldata length");
        vm.expectCall(STUB, abi.encodePacked(ICompactVerifier.verify.selector), 2);
        emit log_named_uint(
            "Two-seat spend gas through Glaux (excluding verifier bodies)",
            meter.spend(account, payload) - TWO_VERIFICATIONS
        );
        emit log_named_uint("Compact header bytes", payload.length - calls.length);
        emit log_named_uint("Call batch bytes", calls.length);
        emit log_named_uint("L2 calldata bytes", payload.length);
    }

    function test_erc1271Gas() public {
        bytes memory sig = new bytes(666);
        bytes memory data = abi.encodeCall(
            CompactModule.isValidSignature, (root, abi.encodePacked(EXPIRY, uint8(0), uint8(1), sig, sig))
        );
        vm.expectCall(STUB, abi.encodePacked(ICompactVerifier.verify.selector), 2);
        emit log_named_uint(
            "ERC-1271 gas through Glaux static relay (excluding verifier bodies)",
            meter.validate(account, data) - TWO_VERIFICATIONS
        );
    }

    function test_keyBlobExtcodecopyGas() public {
        // The blob is the module's first CREATE. Copy the first 897-byte seat from byte 9.
        address blob = address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", address(moduleB), hex"01")))));
        // Pre-expand memory, then time the same EXTCODECOPY twice inside one frame.
        // Each GAS-to-GAS interval includes four PUSHes (12 gas) and the trailing GAS (2 gas).
        bytes memory sample = abi.encodePacked(hex"5a6103816009600073", blob, hex"3c5a");
        // SWAP1 SUB produces start-end. Save first at 928, second at 960, return both words.
        address probe = address(0xc0f1);
        vm.etch(probe, bytes.concat(hex"5f6103c052", sample, hex"90036103a052", sample, hex"90036103c05260406103a0f3"));
        (bool ok, bytes memory result) = probe.staticcall("");
        assertEq(blob.codehash, moduleB.KEYS_HASH(), "blob identity");
        require(ok && result.length == 64, "copy meter failed");
        (uint256 cold, uint256 warm) = abi.decode(result, (uint256, uint256));
        emit log_named_uint("897-byte key EXTCODECOPY gas (cold)", cold - 14);
        emit log_named_uint("897-byte key EXTCODECOPY gas (warm)", warm - 14);
        assertEq(cold - warm, 2500, "account access price difference");
    }
}
