// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Domain-separated digests for Glaux compact PQ modules (`0x1900 || account || structHash`).
library CompactDigest {
    bytes32 internal constant COMPACT_SPEND_V1_TYPEHASH = keccak256(
        "GlauxCompactSpendV1(bytes32 pqRoot,uint256 chainId,uint32 schemeEpoch,address scheme,bytes32 schemeCodeHash,bytes32 policyHash,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 seatA,uint8 seatB,uint8 voterIndex)"
    );

    bytes32 internal constant COMPACT_MESSAGE_V1_TYPEHASH = keccak256(
        "GlauxCompactMessageV1(bytes32 pqRoot,uint256 chainId,uint32 schemeEpoch,address scheme,bytes32 schemeCodeHash,bytes32 policyHash,uint40 validUntil,bytes32 appHash,uint8 seatA,uint8 seatB,uint8 voterIndex)"
    );

    struct SpendParams {
        address account;
        bytes32 pqRoot;
        uint256 chainId;
        uint32 schemeEpoch;
        address scheme;
        bytes32 schemeCodeHash;
        bytes32 policyHash;
        uint64 nonce;
        uint40 validUntil;
        bytes32 callsHash;
        uint8 seatA;
        uint8 seatB;
    }

    struct MessageParams {
        address account;
        bytes32 pqRoot;
        uint256 chainId;
        uint32 schemeEpoch;
        address scheme;
        bytes32 schemeCodeHash;
        bytes32 policyHash;
        uint40 validUntil;
        bytes32 appHash;
        uint8 seatA;
        uint8 seatB;
    }

    /// @dev Both Falcon suites use the 32-byte compact digest as the verifier message. domainTag identifies
    /// the enrollment's message/context convention. The key hash includes all four seat lengths.
    function policyHash(uint8 suiteId, bytes32 verifierCodeHash, bytes32 keysHash, uint8 seatMask, bytes32 domainTag)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(suiteId, verifierCodeHash, keysHash, seatMask, domainTag));
    }

    function wrapFor(address account, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1900", account, structHash));
    }

    function compactSpendPairDigests(SpendParams memory p) internal pure returns (bytes32 digestA, bytes32 digestB) {
        digestA = wrapFor(p.account, _spendStructHash(p, p.seatA));
        digestB = wrapFor(p.account, _spendStructHash(p, p.seatB));
    }

    function compactMessagePairDigests(MessageParams memory p)
        internal
        pure
        returns (bytes32 digestA, bytes32 digestB)
    {
        digestA = wrapFor(p.account, _messageStructHash(p, p.seatA));
        digestB = wrapFor(p.account, _messageStructHash(p, p.seatB));
    }

    function _spendStructHash(SpendParams memory p, uint8 voterIndex) private pure returns (bytes32) {
        return keccak256(
            abi.encode(
                COMPACT_SPEND_V1_TYPEHASH,
                p.pqRoot,
                p.chainId,
                p.schemeEpoch,
                p.scheme,
                p.schemeCodeHash,
                p.policyHash,
                p.nonce,
                p.validUntil,
                p.callsHash,
                p.seatA,
                p.seatB,
                voterIndex
            )
        );
    }

    function _messageStructHash(MessageParams memory p, uint8 voterIndex) private pure returns (bytes32) {
        return keccak256(
            abi.encode(
                COMPACT_MESSAGE_V1_TYPEHASH,
                p.pqRoot,
                p.chainId,
                p.schemeEpoch,
                p.scheme,
                p.schemeCodeHash,
                p.policyHash,
                p.validUntil,
                p.appHash,
                p.seatA,
                p.seatB,
                voterIndex
            )
        );
    }
}
