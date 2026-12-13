// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {TestBase} from "./TestBase.sol";

interface FalconJson {
    function parseJsonTypeArray(string calldata json, string calldata path, string calldata description)
        external
        pure
        returns (bytes memory);
    function parseJsonBytes(string calldata json, string calldata path) external pure returns (bytes memory);
    function parseJsonUintArray(string calldata json, string calldata path) external pure returns (uint256[] memory);
    function parseJsonUint(string calldata json, string calldata path) external pure returns (uint256);
    function toString(uint256 n) external pure returns (string memory);
}

abstract contract FalconVectors is TestBase {
    FalconJson internal constant json = FalconJson(address(vm));
    string internal constant VECTOR_DIR = "test/vectors/falcon512/";

    struct Kat {
        bytes pk897;
        bytes hNtt1024;
        bytes32 digest32;
        bytes sig666;
        uint256[] c;
        int256[] s2;
        uint256 normSq;
    }

    function _file(uint8 suite) internal view returns (string memory) {
        return vm.readFile(string.concat(VECTOR_DIR, suite == 1 ? "round3_padded_kats.json" : "keccak_prng_kats.json"));
    }

    function _kats(uint8 suite) internal view returns (Kat[] memory) {
        return abi.decode(
            json.parseJsonTypeArray(
                _file(suite),
                ".vectors",
                "Kat(bytes pk897,bytes hNtt1024,bytes32 digest32,bytes sig666,uint256[] c,int256[] s2,uint256 normSq)"
            ),
            (Kat[])
        );
    }

    uint256 private _artifactSalt;

    function _deployArtifact(string memory name) internal returns (address deployed) {
        bytes memory init = vm.getCode(name);
        uint256 salt = ++_artifactSalt;
        assembly ("memory-safe") { deployed := create2(0, add(init, 32), mload(init), salt) }
        require(deployed != address(0) && deployed.code.length < 24_576, "Falcon artifact deployment");
    }
}
