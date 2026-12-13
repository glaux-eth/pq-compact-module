// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Adapter interface implemented by compact post-quantum signature verifiers.
interface ICompactVerifier {
    function verify(bytes32 digest, bytes calldata key, bytes calldata signature) external view returns (bool);
}
