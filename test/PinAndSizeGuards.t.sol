// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {TestBase} from "./TestBase.sol";

/// @dev Verifies pinned verifier runtime hashes and exact deployed bytecode sizes across Prague and Osaka.
contract PinAndSizeGuardsTest is TestBase {
    bytes32 private constant SHAKE_HASH = 0xb331b9f8c0b8e5a98f009e9310b4b698b751e13adc358c03dc9d1dd50d6bf2d6;
    bytes32 private constant KECCAK_HASH = 0x22ddfdd076bdecfd8d811368405c0b3d8d53cf5d346de3fb3889fee36d8ceafb;

    function _deploy(bytes memory initCode) private returns (address target) {
        assembly ("memory-safe") {
            target := create(0, add(initCode, 32), mload(initCode))
        }
        require(target != address(0), "deployment failed");
    }

    function test_verifierPinsAndRuntimeSizesMatchReadme() public {
        address shake = _deploy(vm.getCode("Falcon512PaddedShake.sol:Falcon512PaddedShake"));
        address keccak = _deploy(vm.getCode("Falcon512PaddedKeccak.sol:Falcon512PaddedKeccak"));
        address registry = _deploy(vm.getCode("CompactKeyRegistry.sol:CompactKeyRegistry"));
        address module = _deploy(bytes.concat(vm.getCode("CompactModuleV2.sol:CompactModuleV2"), abi.encode(registry)));

        assertEq(shake.codehash, SHAKE_HASH, "SHAKE verifier pin mismatch");
        assertEq(shake.code.length, 8112, "SHAKE verifier size");

        assertEq(keccak.codehash, KECCAK_HASH, "Keccak verifier pin mismatch");
        assertEq(keccak.code.length, 6791, "Keccak verifier size");

        assertEq(registry.code.length, 2154, "CompactKeyRegistry size");
        assertEq(module.code.length, 12_140, "CompactModuleV2 size");
        assertEq(vm.getDeployedCode("CompactModule.sol:CompactModule").length, 7388, "CompactModule v1 template size");
    }
}
