// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Arithmetic in F_12289[X]/(X^512 + 1) using Falcon's bit-reversed NTT.
/// @dev A buffer holds 64 words with eight 32-bit lanes per word, coefficient zero first (MSB).
library Ntt512 {
    error InvalidCanonicalKey();

    // Entry k = 2^16 * psi^bitreverse9(k) mod q, with psi = 49 or its inverse.
    bytes private constant GM_MONT = hex"0ffb1ed02b342bc81b3010f61883261f063718ff25051492024a16c11d7225ee"
        hex"046e190706af03c51bbb1dfa0e9f192a28ae1fa4075d06980554285927b423dc"
        hex"2fb2186003e5007512af1137060d1ba00b0d193a114f22ad1be80a0416200fca"
        hex"2f9d01b029ff04d51dba05fe0f8f1eb7088518a4221019aa12eb069a000e0f20"
        hex"15c124982f8307e31d77090b12411cac0611048420d12c7d03fc0b972a141b85"
        hex"0cf42be414a52d3a298d276625151824243d17f20cfb037328e501e905de0b23"
        hex"2b3526010ab62fd1136a28f1275e04ab02da06e20f0e07ee17042aaa233c149a"
        hex"23db0e140ec627de0c6c0d8b123c098e1dbd24aa03421e171ab40d4b14e72ff4"
        hex"0dfc06cb2a44263b27e10fe62fda214d28a10abd1caa294e179803af247205c5"
        hex"1ad125c40e0119e92f710fdf0e641e001ffc1af60dcd264f17ca02d727731b5b"
        hex"1b21079d2603293f17a9017a1ebf223b22c5240d228e11c725752d901dce2275"
        hex"1630135c186b20c427ac221309250c5705bb155421691e670a590910234c182c"
        hex"02e10e72125b167923560e67001003921442292311c807ac0db520f41d5c1505"
        hex"29ed0cd11b7d04240b4f1bf422b714ed190920050b9218e713c819ea15f90116"
        hex"03a427f522df1dda015f245200ed16e21e0c0c4a2f5e1da208052c150eda1454"
        hex"11fa06d42c2401540e7f1206012c2af113ce27412d602fd71cfd29d316721616"
        hex"0efb15b104c8211c24150f0500fa2bc9108118b625d02fde10280ada02b42268"
        hex"190a1a3e277928b20eaf1cbc2c6120f119250e4418c62312150f08e0194c1cf8"
        hex"20e22a482ed21665036c1b76087709840d722401200e12fa174c0aba1c0a059a"
        hex"1cdd22af29a52cc1107c05982a5010e8216d074b24ee09700ee8237402ae1511"
        hex"09db10f317e3026b03a90b121e5f0ccf093b1d4017e013c0033827dc2daa0459"
        hex"0aa72678038007ec13d30a5e28e01ecc2f89153a0bfe190023ac2d982f7911a8"
        hex"04f9260b2ccc26d1273725f808d624b72bb8013b119f048617ad1a5f2e590165"
        hex"1cc711c603d7215620a0278e1d6a2425110f14650f9f22490c591b4e10222d84"
        hex"0d2e2cd506d9012421e90af6288a2f9c16a82e230c6d07c40400247c09ad2ab0"
        hex"11e61a5e0e23157f1471099f21161de21f1c18fb042f04f80d922b250cdb2c50"
        hex"21362506266d04e50741185912702d29179226590d0b07050b3f186214500842"
        hex"1f1a24892c63156317c42581100c1c9b28c624ff04f701981aff0c0701682054"
        hex"2d0f23c423592d13035221a903101eef208e2f8a073627e52f981e932e7f15e0"
        hex"263303f402d10ae01a14199814e411481aa020d526e7141e093415b014930535"
        hex"226125bd1c8c169c132e038d2d5d112b202e1a1e10ce0be408ed2fd907ab2400"
        hex"10c82e8e02b7111326411314096b27f60a5a03490f3227f71c5021392bbc1a20";

    bytes private constant IGM_MONT = hex"0ffb1131043904cd09e2177e1f0b14d10a13128f19402db71b6f0afc170229ca"
        hex"0c25084d07a82aad296928a4105d075316d72162120714462c3c295216fa2b93"
        hex"20e12ff329671d1616570df1175d277c114a20722a0312472b2c06022e510064"
        hex"203719e125fd14190d541eb216c724f4146129f41eca1d522f8c2c1c17a1004f"
        hex"000d1b1a22b6154d11ea2cbf0b57124426731dc5227623950823213b21ed0c26"
        hex"1b670cc5055718fd281320f3291f2d272b5608a307101c970030254b0a0004cc"
        hex"24de2a232e18071c2c8e2306180f0bc417dd0aec089b067402c71b5c041d230d"
        hex"147c05ed246a2c0503840f302b7d29f013551dc026f6128a281e007e0b691a40"
        hex"19eb198f062e1304002a02a108c01c3305102ed51dfb21822ead03dd292d1e07"
        hex"1bad212703ec27fc125f00a323b711f5191f2f140baf2ea212270d22080c2c5d"
        hex"2eeb1a0816171c39171a246f0ffc16f81b140d4a140d24b22bdd148423300614"
        hex"1afc12a50f0d224c28551e3906de1bbf2c6f2ff1219a0cab19881da6218f2d20"
        hex"17d50cb526f125a8119a0e981aad2a4623aa26dc0dee08550f3d17961ca519d1"
        hex"0d8c123302710a8c1e3a0d730bf40d3c0dc611422e87185806c209fe286414e0"
        hex"14a6088e2d2a183709b22234150b10051201219d20220090161822000a3d1530"
        hex"2a3c0b8f2c52186906b31357254407600eb40027201b082009c605bd29362205"
        hex"15e104450ec813b1080a20cf2cb825a7080b26961ced09c01eee2d4a01731f39"
        hex"0c01285600282714241d1f3315e30fd31ed602a42c741cd3196513750a440da0"
        hex"2acc1b6e1a5126cd1be3091a0f2c15611eb91b1d166915ed25212d302c0d09ce"
        hex"1a210182116e0069081c28cb00770f7311122cf10e582caf02ee0ca80c3d02f2"
        hex"0fad2e9923fa15022e692b0a0b02073b13661ff50a80183d1a9e039e0b7810e7"
        hex"27bf1bb1179f24c228fc22f609a8186f02d81d9117a828c02b1c09940afb0ecb"
        hex"03b1232604dc226f2b092bd2170610e5121f0eeb26621b901a8221de15a31e1b"
        hex"055126540b852c01283d239401de195900650777250b0e182edd2928032c22d3"
        hex"027d1fdf14b323a80db820621b9c1ef20bdc129708730f610eab2c2a1e3b133a"
        hex"2e9c01a815a218542b7b1e622ec604490b4a272b0a0908ca0930033509f62b08"
        hex"1e59008802690c55170124031ac700781135072125a31c2e28152c810989255a"
        hex"2ba8025708252cc91c41182112c126c6233211a224ef2c582d96181e1f0e2626"
        hex"1af02d530c8d211926910b1328b60e941f1905b12a691f850340065c0d521324"
        hex"2a6713f7254718b51d070ff30c00228f267d278a148b2c95199c012f05b90f1f"
        hex"130916b527211af20cef173b21bd16dc0f1003a013452152074f088815c316f7"
        hex"0d992d4d25271fd900230a31174b1f8004382f0720fc0bec0ee52b391a502106";

    uint256 private constant LOW16 = 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff;
    uint256 private constant TWO_Q = 0x0000600200006002000060020000600200006002000060020000600200006002;
    uint256 private constant FLAG = 0x0001000000010000000100000001000000010000000100000001000000010000;
    uint256 private constant BIAS_Q = 0x0000cfff0000cfff0000cfff0000cfff0000cfff0000cfff0000cfff0000cfff;
    uint256 private constant BIAS_2Q = 0x00009ffe00009ffe00009ffe00009ffe00009ffe00009ffe00009ffe00009ffe;

    function validateKey1024(bytes calldata key) internal pure returns (bool valid) {
        if (key.length != 1024) return false;
        assembly ("memory-safe") {
            let bad := 0
            let high := 0x8000800080008000800080008000800080008000800080008000800080008000
            let bias := 0x4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff
            for { let pos := key.offset } lt(pos, add(key.offset, 1024)) { pos := add(pos, 32) } {
                let w := calldataload(pos)
                bad := or(bad, and(high, or(w, add(and(w, not(high)), bias))))
            }
            valid := iszero(bad)
        }
    }

    function canonicalToNtt(bytes calldata pk) internal pure returns (bytes memory out) {
        if (pk.length != 897 || pk[0] != 0x09) revert InvalidCanonicalKey();
        uint256 ptr;
        bool badCoeff;
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, 2048))
            let src := add(pk.offset, 1)
            for { let dst := ptr } lt(dst, add(ptr, 2048)) { dst := add(dst, 32) } {
                let bits := calldataload(src)
                src := add(src, 14)
                let packed := 0
                for { let j := 0 } lt(j, 8) { j := add(j, 1) } {
                    let x := shr(242, bits)
                    badCoeff := or(badCoeff, gt(x, 12288))
                    packed := or(shl(32, packed), x)
                    bits := shl(14, bits)
                }
                mstore(dst, packed)
            }
        }
        if (badCoeff) revert InvalidCanonicalKey();
        nttForward(ptr);
        out = new bytes(1024);
        assembly ("memory-safe") {
            function pack(w) -> v {
                let m := 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff
                v := and(or(w, shr(16, w)), m)
                m := 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff
                v := and(or(v, shr(32, v)), m)
                v := and(or(v, shr(64, v)), 0xffffffffffffffffffffffffffffffff)
            }
            let dst := add(out, 32)
            for { let src := ptr } lt(src, add(ptr, 2048)) { src := add(src, 64) } {
                mstore(dst, or(shl(128, pack(mload(src))), pack(mload(add(src, 32)))))
                dst := add(dst, 32)
            }
        }
    }

    /// @dev The caller has validated the 1024-byte NTT key in calldata.
    function pointwiseMul(uint256 ptr, bytes calldata key) internal pure {
        assembly ("memory-safe") {
            function product(w, k) -> p {
                p := shl(224, mulmod(and(shr(224, w), 0xffff), and(shr(240, k), 0xffff), 12289))
                p := or(p, shl(192, mulmod(and(shr(192, w), 0xffff), and(shr(224, k), 0xffff), 12289)))
                p := or(p, shl(160, mulmod(and(shr(160, w), 0xffff), and(shr(208, k), 0xffff), 12289)))
                p := or(p, shl(128, mulmod(and(shr(128, w), 0xffff), and(shr(192, k), 0xffff), 12289)))
                p := or(p, shl(96, mulmod(and(shr(96, w), 0xffff), and(shr(176, k), 0xffff), 12289)))
                p := or(p, shl(64, mulmod(and(shr(64, w), 0xffff), and(shr(160, k), 0xffff), 12289)))
                p := or(p, shl(32, mulmod(and(shr(32, w), 0xffff), and(shr(144, k), 0xffff), 12289)))
                p := or(p, shl(0, mulmod(and(shr(0, w), 0xffff), and(shr(128, k), 0xffff), 12289)))
            }
            let src := key.offset
            for { let dst := ptr } lt(dst, add(ptr, 2048)) { dst := add(dst, 64) } {
                let k := calldataload(src)
                mstore(dst, product(mload(dst), k))
                mstore(add(dst, 32), product(mload(add(dst, 32)), shl(128, k)))
                src := add(src, 32)
            }
        }
    }

    function nttForward(uint256 ptr) internal pure {
        _transform(ptr, GM_MONT, false);
    }

    function nttInverse(uint256 ptr) internal pure {
        _transform(ptr, IGM_MONT, true);
    }

    function _transform(uint256 ptr, bytes memory table, bool inverse) private pure {
        assembly ("memory-safe") {
            // At stage boundaries each lane is < 2q, so its sum or biased difference
            // is < 4q. Even (4q - 1) * (q - 1) + 65535*q fits in a 32-bit lane.
            function mont(z) -> r {
                let m := and(mul(and(z, LOW16), 12287), LOW16)
                // Each 32-bit lane sum is divisible by 2^16 and fits in 32 bits.
                r := shr(16, add(z, mul(m, 12289)))
            }
            function reduce2(x) -> r {
                let over := shr(16, and(add(x, BIAS_2Q), FLAG))
                r := sub(x, mul(over, 24578))
            }
            function canonical(x) -> r {
                let over := shr(16, and(add(x, BIAS_Q), FLAG))
                r := sub(x, mul(over, 12289))
            }
            function butterflyForward(pos, stride, w) {
                let a := mload(pos)
                let b := mload(add(pos, stride))
                b := mont(mul(b, w))
                mstore(pos, reduce2(add(a, b)))
                mstore(add(pos, stride), reduce2(sub(add(a, TWO_Q), b)))
            }
            // Process four words per iteration wherever the butterfly stride permits.
            function stageForward(buf, tw, stride) {
                for { let pos := buf } lt(pos, add(buf, 2048)) { pos := add(pos, stride) } {
                    let root := shr(240, mload(tw))
                    tw := add(tw, 2)
                    let end := add(pos, stride)
                    for {} lt(pos, end) { pos := add(pos, 128) } {
                        butterflyForward(pos, stride, root)
                        butterflyForward(add(pos, 32), stride, root)
                        butterflyForward(add(pos, 64), stride, root)
                        butterflyForward(add(pos, 96), stride, root)
                    }
                }
            }
            function outerForward(buf, tab) {
                stageForward(buf, add(tab, 2), 1024)
                stageForward(buf, add(tab, 4), 512)
                stageForward(buf, add(tab, 8), 256)
                stageForward(buf, add(tab, 16), 128)
                {
                    let tw := add(tab, 32)
                    for { let pos := buf } lt(pos, add(buf, 2048)) { pos := add(pos, 128) } {
                        let root := shr(240, mload(tw))
                        tw := add(tw, 2)
                        butterflyForward(pos, 64, root)
                        butterflyForward(add(pos, 32), 64, root)
                    }
                }
                {
                    let tw := add(tab, 64)
                    for { let pos := buf } lt(pos, add(buf, 2048)) { pos := add(pos, 64) } {
                        let root := shr(240, mload(tw))
                        tw := add(tw, 2)
                        butterflyForward(pos, 32, root)
                    }
                }
            }
            // Intra-word butterflies use 1, 2 and 4 distinct twiddles respectively.
            function layer4Forward(word, tw) -> r {
                let mask := 0x00000000000000000000000000000000ffffffffffffffffffffffffffffffff
                let a := and(shr(128, word), mask)
                let b := and(word, mask)
                b := mont(mul(b, shr(240, tw)))
                r := reduce2(or(shl(128, add(a, b)), and(mask, sub(add(a, TWO_Q), b))))
            }
            function layer2Forward(word, tw) -> r {
                let mask := 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff
                let a := and(shr(64, word), mask)
                let b := and(word, mask)
                let hi := mul(and(b, shl(128, 0xffffffffffffffff)), shr(240, tw))
                let lo := mul(and(b, 0xffffffffffffffff), and(shr(224, tw), 0xffff))
                b := mont(or(hi, lo))
                r := reduce2(or(shl(64, add(a, b)), and(mask, sub(add(a, TWO_Q), b))))
            }
            function layer1Forward(word, tw) -> r {
                let mask := 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff
                let a := and(shr(32, word), mask)
                let b := and(word, mask)
                let p0 := mul(and(b, shl(192, 0xffffffff)), shr(240, tw))
                let p1 := mul(and(b, shl(128, 0xffffffff)), and(shr(224, tw), 0xffff))
                let p2 := mul(and(b, shl(64, 0xffffffff)), and(shr(208, tw), 0xffff))
                let p3 := mul(and(b, 0xffffffff), and(shr(192, tw), 0xffff))
                b := mont(or(or(p0, p1), or(p2, p3)))
                r := reduce2(or(shl(32, add(a, b)), and(mask, sub(add(a, TWO_Q), b))))
            }
            function innerForward(buf, tab) {
                for { let i := 0 } lt(i, 64) { i := add(i, 1) } {
                    let pos := add(buf, shl(5, i))
                    let w := mload(pos)
                    w := layer4Forward(w, mload(add(tab, add(128, shl(1, i)))))
                    w := layer2Forward(w, mload(add(tab, add(256, shl(2, i)))))
                    w := layer1Forward(w, mload(add(tab, add(512, shl(3, i)))))
                    mstore(pos, canonical(w))
                }
            }
            function butterflyInverse(pos, stride, w) {
                let a := mload(pos)
                let b := mload(add(pos, stride))
                mstore(pos, reduce2(add(a, b)))
                mstore(add(pos, stride), mont(mul(sub(add(a, TWO_Q), b), w)))
            }
            // Process four words per iteration wherever the butterfly stride permits.
            function stageInverse(buf, tw, stride) {
                for { let pos := buf } lt(pos, add(buf, 2048)) { pos := add(pos, stride) } {
                    let root := shr(240, mload(tw))
                    tw := add(tw, 2)
                    let end := add(pos, stride)
                    for {} lt(pos, end) { pos := add(pos, 128) } {
                        butterflyInverse(pos, stride, root)
                        butterflyInverse(add(pos, 32), stride, root)
                        butterflyInverse(add(pos, 64), stride, root)
                        butterflyInverse(add(pos, 96), stride, root)
                    }
                }
            }
            function outerInverse(buf, tab) {
                {
                    let tw := add(tab, 64)
                    for { let pos := buf } lt(pos, add(buf, 2048)) { pos := add(pos, 64) } {
                        let root := shr(240, mload(tw))
                        tw := add(tw, 2)
                        butterflyInverse(pos, 32, root)
                    }
                }
                {
                    let tw := add(tab, 32)
                    for { let pos := buf } lt(pos, add(buf, 2048)) { pos := add(pos, 128) } {
                        let root := shr(240, mload(tw))
                        tw := add(tw, 2)
                        butterflyInverse(pos, 64, root)
                        butterflyInverse(add(pos, 32), 64, root)
                    }
                }
                stageInverse(buf, add(tab, 16), 128)
                stageInverse(buf, add(tab, 8), 256)
                stageInverse(buf, add(tab, 4), 512)
            }
            // Intra-word butterflies use 1, 2 and 4 distinct twiddles respectively.
            function layer4Inverse(word, tw) -> r {
                let mask := 0x00000000000000000000000000000000ffffffffffffffffffffffffffffffff
                let a := and(shr(128, word), mask)
                let b := and(word, mask)
                let hi := shl(128, reduce2(add(a, b)))
                b := and(mask, sub(add(a, TWO_Q), b))
                r := or(hi, mont(mul(b, shr(240, tw))))
            }
            function layer2Inverse(word, tw) -> r {
                let mask := 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff
                let a := and(shr(64, word), mask)
                let b := and(word, mask)
                let sum := shl(64, reduce2(add(a, b)))
                b := and(mask, sub(add(a, TWO_Q), b))
                let hi := mul(and(b, shl(128, 0xffffffffffffffff)), shr(240, tw))
                let lo := mul(and(b, 0xffffffffffffffff), and(shr(224, tw), 0xffff))
                b := mont(or(hi, lo))
                r := or(sum, b)
            }
            function layer1Inverse(word, tw) -> r {
                let mask := 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff
                let a := and(shr(32, word), mask)
                let b := and(word, mask)
                let sum := shl(32, reduce2(add(a, b)))
                b := and(mask, sub(add(a, TWO_Q), b))
                let p0 := mul(and(b, shl(192, 0xffffffff)), shr(240, tw))
                let p1 := mul(and(b, shl(128, 0xffffffff)), and(shr(224, tw), 0xffff))
                let p2 := mul(and(b, shl(64, 0xffffffff)), and(shr(208, tw), 0xffff))
                let p3 := mul(and(b, 0xffffffff), and(shr(192, tw), 0xffff))
                b := mont(or(or(p0, p1), or(p2, p3)))
                r := or(sum, b)
            }
            function innerInverse(buf, tab) {
                for { let i := 0 } lt(i, 64) { i := add(i, 1) } {
                    let pos := add(buf, shl(5, i))
                    let w := mload(pos)
                    w := layer1Inverse(w, mload(add(tab, add(512, shl(3, i)))))
                    w := layer2Inverse(w, mload(add(tab, add(256, shl(2, i)))))
                    w := layer4Inverse(w, mload(add(tab, add(128, shl(1, i)))))
                    mstore(pos, w)
                }
            }
            let roots := add(table, 32)
            switch inverse
            case 0 {
                outerForward(ptr, roots)
                innerForward(ptr, roots)
            }
            default {
                innerInverse(ptr, roots)
                outerInverse(ptr, roots)
                // Fuse the final stride and division by 512. The upper half uses
                // 2^16 / 512 = 128. The lower half uses inverseRoot[1] / 512.
                let scaledRoot := mod(mul(shr(240, mload(add(roots, 2))), 12265), 12289)
                for { let pos := ptr } lt(pos, add(ptr, 1024)) { pos := add(pos, 32) } {
                    let a := mload(pos)
                    let b := mload(add(pos, 1024))
                    mstore(pos, canonical(mont(shl(7, add(a, b)))))
                    mstore(add(pos, 1024), canonical(mont(mul(sub(add(a, TWO_Q), b), scaledRoot))))
                }
            }
            // Only the transformed caller buffer escapes. Reuse the temporary roots.
            mstore(0x40, table)
        }
    }
}
