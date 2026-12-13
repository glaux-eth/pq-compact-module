// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Ntt512} from "./verifiers/Ntt512.sol";

interface IPublication {
    function publication() external view returns (bytes memory);
}

/// @dev Fixed initcode makes the CREATE2 address derivable from the content hash alone.
contract CompactKeyBlob {
    constructor() {
        bytes memory blob = IPublication(msg.sender).publication();
        assembly ("memory-safe") {
            return(add(blob, 32), mload(blob))
        }
    }
}

/// @notice Content-addressed Falcon key storage. Runtime is STOP, four big-endian
/// uint16 seat lengths, then the occupied seats' NTT keys in ascending seat order.
contract CompactKeyRegistry is IPublication {
    error BadBlob();

    function pointerOf(bytes32 keysHash) public view returns (address) {
        return address(
            uint160(
                uint256(
                    keccak256(
                        abi.encodePacked(
                            bytes1(0xff), address(this), keysHash, keccak256(type(CompactKeyBlob).creationCode)
                        )
                    )
                )
            )
        );
    }

    function publish(bytes calldata blob) external returns (bytes32 keysHash, address target) {
        keysHash = keccak256(blob);
        target = pointerOf(keysHash);
        if (target.codehash == keysHash && blob.length != 0) return (keysHash, target);
        _validate(blob);

        // Only the fixed constructor runs while the publication buffer is live.
        assembly ("memory-safe") {
            tstore(0, blob.length)
            for { let i := 0 } lt(i, blob.length) { i := add(i, 32) } {
                tstore(add(1, i), calldataload(add(blob.offset, i)))
            }
        }
        address deployed = address(new CompactKeyBlob{salt: keysHash}());
        assembly ("memory-safe") { tstore(0, 0) }
        if (deployed != target || target.codehash != keysHash) revert BadBlob();
    }

    function publication() external view returns (bytes memory blob) {
        uint256 length;
        assembly ("memory-safe") { length := tload(0) }
        blob = new bytes(length);
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, length) { i := add(i, 32) } {
                mstore(add(add(blob, 32), i), tload(add(1, i)))
            }
        }
    }

    function _validate(bytes calldata blob) private pure {
        if (blob.length < 9 || blob[0] != 0) revert BadBlob();
        uint256 cursor = 9;
        uint256 count;
        bytes32[4] memory hashes;
        for (uint256 i; i < 4; ++i) {
            uint256 length = uint16(bytes2(blob[1 + 2 * i:3 + 2 * i]));
            if (length == 0) continue;
            if (length != 1024 || cursor + length > blob.length) revert BadBlob();
            bytes calldata key = blob[cursor:cursor + length];
            if (!Ntt512.validateKey1024(key)) revert BadBlob();
            bytes32 hash = keccak256(key);
            for (uint256 j; j < count; ++j) {
                if (hash == hashes[j]) revert BadBlob();
            }
            hashes[count++] = hash;
            cursor += length;
        }
        if (count < 2 || cursor != blob.length) revert BadBlob();
    }
}
