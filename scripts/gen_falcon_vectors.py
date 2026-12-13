"""Generate deterministic public test fixtures. Never enroll these public-seed keys.
Requires Python 3.9+, a C compiler and the bundled, checksum-pinned reference ZIP.
--sign requests.json takes [{suite, seat, digest32}, ...] and prints {vectors:[...]}.
"""

import argparse
import ctypes as C
import functools
import hashlib
import io
import itertools
import json
import math
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

N, Q, PSI, BOUND = 512, 12289, 49, 34_034_726
ARCHIVE = "Falcon-impl-20211101"
ARCHIVE_HASH = "d9f982bd825b9903b57b686d6d26018dac173a1dff09f224cc39302f9d85a595"
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "test" / "vectors" / "falcon512"
PREFIX = b"Glaux public Falcon-512 test vectors v1/"
SOURCES = "codec common falcon fft fpr keygen rng shake sign vrfy".split()
ETHFALCON = "16df086603d3eba46ca2136a52cafec2b4f99c09"


def hx(data):
    return "0x" + bytes(data).hex()


def build_reference(archive, build):
    contents = archive.read_bytes()
    if hashlib.sha256(contents).hexdigest() != ARCHIVE_HASH:
        raise ValueError("Falcon reference archive SHA-256 mismatch")
    with zipfile.ZipFile(io.BytesIO(contents)) as z:
        for name in [s + ".c" for s in SOURCES] + ["config.h", "falcon.h", "fpr.h", "inner.h"]:
            (build / name).write_bytes(z.read(ARCHIVE + "/" + name))
    library = build / "falcon.so"
    subprocess.run([os.environ.get("CC", "cc"), "-std=c99", "-O2", "-fPIC",
                    "-shared", "-DFALCON_FPEMU=1", "-DFALCON_AVX2=0",
                    *[s + ".c" for s in SOURCES], "-o", str(library)], cwd=build, check=True,
                   env={**os.environ, "TMPDIR": str(build)})
    return C.CDLL(str(library))


def unpack_fixed(data, width, signed=False):
    if len(data) * 8 != N * width:
        raise ValueError("wrong fixed-width polynomial length")
    bits = int.from_bytes(data, "big")
    mask = (1 << width) - 1
    values = [(bits >> (width * i)) & mask for i in reversed(range(N))]
    if signed:
        values = [v if v < 1 << (width - 1) else v - (1 << width) for v in values]
    return values


def public_ntt(h):
    # Direct evaluation, independent of the verifier's butterfly schedule.
    result = bytearray()
    for i in range(N):
        rev = int(f"{i:09b}"[::-1], 2)
        root = pow(PSI, 2 * rev + 1, Q)
        value = 0
        for a in reversed(h):
            value = (value * root + a) % Q
        result += value.to_bytes(2, "big")
    return bytes(result)


def compress(s2):
    pieces = []
    for x in s2:
        mag = abs(x)
        if mag > 2047:
            raise ValueError("coefficient overflow")
        pieces.append(f"{int(x < 0)}{mag & 127:07b}" + "0" * (mag >> 7) + "1")
    payload = "".join(pieces)
    if len(payload) > 5000:
        return None
    return int(payload.ljust(5000, "0"), 2).to_bytes(625, "big")


def decompress(sig):
    if len(sig) != 666 or sig[0] != 0x39:
        raise ValueError("invalid signature framing")
    bits = "".join(f"{b:08b}" for b in sig[41:])
    offset, result = 0, []
    for _ in range(N):
        end = bits.index("1", offset + 8)
        high = end - offset - 8
        mag = int(bits[offset + 1:offset + 8], 2) + 128 * high
        neg = bits[offset] == "1"
        if high > 15 or (neg and mag == 0):
            raise ValueError("invalid compressed coefficient")
        result.append(-mag if neg else mag)
        offset = end + 1
    if "1" in bits[offset:]:
        raise ValueError("nonzero signature padding")
    return result, offset


def keccak256_short(data):
    """Legacy Keccak-256 for single-rate-block transcripts (76 bytes in suite 2)."""
    if len(data) >= 136:
        raise ValueError("transcript must fit in one Keccak rate block")
    padded = bytearray(136)
    padded[:len(data)] = data
    padded[len(data)] = 1
    padded[-1] |= 128
    state = [int.from_bytes(padded[i:i + 8], "little") for i in range(0, 136, 8)] + [0] * 8
    mask = (1 << 64) - 1

    def rol(x, n):
        return ((x << n) | (x >> (64 - n))) & mask

    lfsr = 1
    for _ in range(24):
        columns = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20] for x in range(5)]
        for x in range(5):
            delta = columns[(x-1) % 5] ^ rol(columns[(x+1) % 5], 1)
            for y in range(0, 25, 5):
                state[x+y] ^= delta
        x, y, carry = 1, 0, state[1]
        for t in range(24):
            x, y = y, (2*x + 3*y) % 5
            i = x + 5*y
            state[i], carry = rol(carry, ((t+1)*(t+2)//2) % 64), state[i]
        for y in range(0, 25, 5):
            row = state[y:y+5]
            for x in range(5):
                state[y+x] ^= ~row[(x+1) % 5] & row[(x+2) % 5]
        for j in range(7):
            if lfsr & 1:
                state[0] ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 255
    return b"".join(v.to_bytes(8, "little") for v in state[:4])


def blocks(suite, transcript):
    if suite == 1:
        shake = hashlib.shake_256(transcript)
        for i in itertools.count():
            yield shake.digest(136 * (i + 1))[-136:]
    elif suite == 2:
        for i in itertools.count():
            yield keccak256_short(transcript + i.to_bytes(4, "big"))
    else:
        raise ValueError("suite must be 1 or 2")


def sample(blocks_iter):
    c, draws = [], 0
    for block in blocks_iter:
        for i in range(0, len(block), 2):
            t = int.from_bytes(block[i:i + 2], "big")
            draws += 1
            if t < 5 * Q:
                c.append(t % Q)
                if len(c) == N:
                    return c, draws
    raise ValueError("insufficient XOF output")


def centered(x):
    return (x + Q // 2) % Q - Q // 2


def schoolbook_norm(c, s2, h):
    product = [0] * (2 * N)
    for i, a in enumerate(s2):
        for j, b in enumerate(h):
            product[i + j] += a * b
    return sum(centered(c[i] - product[i] + product[i + N]) ** 2 + s2[i] ** 2 for i in range(N))


class Reference:
    def __init__(self, library):
        self.lib = library
        self.tmp = (C.c_uint64 * ((78 * N + 14) // 8))()
        p, z, u = C.c_void_p, C.c_size_t, C.c_uint
        bindings = {
            "shake256_init_prng_from_seed": (None, [p, p, z]),
            "falcon_keygen_make": (C.c_int, [p, u, p, z, p, z, p, z]),
            "falcon_sign_dyn": (C.c_int, [p, p, C.POINTER(z), C.c_int, p, z, p, z, p, z]),
            "falcon_verify": (C.c_int, [p, z, C.c_int, p, z, p, z, p, z]),
            "falcon_inner_complete_private": (C.c_int, [p, p, p, p, u, p]),
            "falcon_inner_sign_dyn": (None, [p, p, p, p, p, p, p, u, p]),
        }
        for name, (result, args) in bindings.items():
            fn = getattr(library, name)
            fn.argtypes, fn.restype = args, result

    def rng(self, seed):
        ctx = (C.c_uint64 * 26)()
        self.lib.shake256_init_prng_from_seed(ctx, seed, len(seed))
        return ctx

    @functools.lru_cache(maxsize=3)
    def key(self, seat):
        if seat not in range(4):
            raise ValueError("fixture seats range from 0 to 3")
        ctx = self.rng(PREFIX + b"key/" + bytes([seat]))
        sk, pk = C.create_string_buffer(1281), C.create_string_buffer(897)
        if self.lib.falcon_keygen_make(ctx, 9, sk, len(sk), pk, len(pk), self.tmp, C.sizeof(self.tmp)):
            raise ValueError("reference key generation failed")
        assert pk.raw[0] == 9
        h = unpack_fixed(pk.raw[1:], 14)
        assert max(h) < Q
        return sk.raw, pk.raw, h, public_ntt(h)

    def standard_signature(self, sk, pk, digest, seed):
        rng = self.rng(seed)
        sig, size = C.create_string_buffer(666), C.c_size_t(666)
        if self.lib.falcon_sign_dyn(rng, sig, C.byref(size), 2, sk, len(sk), digest, 32,
                                    self.tmp, C.sizeof(self.tmp)) or size.value != 666:
            raise ValueError("reference padded signing failed")
        if self.lib.falcon_verify(sig, size.value, 2, pk, len(pk), digest, 32, self.tmp, C.sizeof(self.tmp)):
            raise ValueError("reference rejected Round-3 padded signature")
        return sig.raw

    def keccak_signature(self, sk, digest, seed):
        # Replace only the hash-to-point. The Falcon C NTRU sampler takes hm directly.
        nonce = hashlib.shake_256(seed + b"/nonce").digest(40)
        c, _ = sample(blocks(2, nonce + digest))
        hm = (C.c_uint16 * N)(*c)
        poly = C.c_int8 * N
        f = poly(*unpack_fixed(sk[1:385], 6, signed=True))
        g = poly(*unpack_fixed(sk[385:769], 6, signed=True))
        big_f = poly.from_buffer_copy(sk[769:])
        big_g = poly()
        if not self.lib.falcon_inner_complete_private(big_g, f, g, big_f, 9, self.tmp):
            raise ValueError("reference NTRU basis completion failed")
        rng = self.rng(seed + b"/sampler")
        s2 = (C.c_int16 * N)()
        while True:
            self.lib.falcon_inner_sign_dyn(s2, rng, f, g, big_f, big_g, hm, 9, self.tmp)
            payload = compress(s2)
            if payload is not None:
                return bytes([0x39]) + nonce + payload

    def vector(self, suite, seat, digest):
        if suite not in (1, 2) or len(digest) != 32:
            raise ValueError("expected suite 1 or 2 and a 32-byte digest")
        sk, pk, h, ntt = self.key(seat)
        seed = PREFIX + b"signature/" + bytes([suite, seat]) + digest
        sig = (self.standard_signature(sk, pk, digest, seed) if suite == 1
               else self.keccak_signature(sk, digest, seed))
        s2, payload_bits = decompress(sig)
        c, draws = sample(blocks(suite, sig[1:41] + digest))
        norm = schoolbook_norm(c, s2, h)
        if norm > BOUND or compress(s2) != sig[41:]:
            raise ValueError("independent polynomial/encoding verification failed")
        return dict(suite=suite, seat=seat, pk897=hx(pk), hNtt1024=hx(ntt), digest32=hx(digest),
                    sig666=hx(sig), c=c, s2=s2, normSq=norm, draws=draws, payloadBits=payload_bits)


def wire_norm_boundaries(ref, vectors):
    """Translate signed KATs by two rotations of the NTRU lattice vector (g,-f).

    Since f*h = g in the ring, the public equation and transcript stay fixed.
    The shifts were found by solving the quadratic norm equation over integers.
    """
    result = []
    for index, (i, j, k, m) in enumerate([(24, 214, 5, 17), (1, 497, 21, -3)]):
        row = vectors[index]
        sk, pk, h, _ = ref.key(row["seat"])
        f = unpack_fixed(sk[1:385], 6, signed=True)

        def shifted(degree):
            return [-x for x in f[N-degree:]] + f[:N-degree]

        s2 = [x - k*a - m*b for x, a, b in zip(row["s2"], shifted(i), shifted(j))]
        norm = schoolbook_norm(row["c"], s2, h)
        digest = bytes.fromhex(row["digest32"][2:])
        sig = bytes.fromhex(row["sig666"][2:84]) + compress(s2)
        status = ref.lib.falcon_verify(sig, len(sig), 2, pk, len(pk), digest, len(digest),
                                       ref.tmp, C.sizeof(ref.tmp))
        if norm != BOUND + index or status != (0 if index == 0 else -4):
            raise ValueError("exact wire norm disagrees with Round-3 reference")
        result.append(dict(katIndex=index, sig666=hx(sig), normSq=norm, accepted=not index))
    return result


def boundaries(ref, vectors):
    norms = []
    for n in (BOUND, BOUND + 1):
        left, coefficients = n, []
        while left:
            a = math.isqrt(left)
            coefficients.append(a)
            left -= a * a
        norms.append(dict(s1Prefix=coefficients, normS2=0, normSq=n, accepted=n <= BOUND))
    endpoints = [2047, -2047] + [0] * (N - 2)
    sig = b"\x39" + bytes(40) + compress(endpoints)
    first = vectors[0]
    transcript = bytes.fromhex(first["sig666"][4:84] + first["digest32"][2:])
    # 101 rejects then 512 accepts forces the 613th draw into SHAKE-rate block ten.
    candidates = [65535] * 100 + [5 * Q] + [5 * Q - 1] + [0] * 511
    stream = b"".join(x.to_bytes(2, "big") for x in candidates)
    c, draws = sample(stream[i:i + 136] for i in range(0, len(stream), 136))
    return dict(norm=norms, wireNorm=wire_norm_boundaries(ref, vectors),
                centering=[dict(residue=x, centered=centered(x))
                                      for x in [0, 6144, 6145, 12288]],
                coefficient=dict(sig666=hx(sig), s2Prefix=endpoints[:2], normS2=2 * 2047 ** 2),
                shake=dict(transcript72=hx(transcript), block10=hx(hashlib.shake_256(transcript).digest(1360)[-136:])),
                sampler=dict(inputU16BE=hx(stream), draws=draws, c=c))


def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def generate(ref):
    OUT.mkdir(parents=True, exist_ok=True)
    hashes, suites = {}, []
    for suite, name in [(1, "round3_padded_kats.json"), (2, "keccak_prng_kats.json")]:
        vectors = [ref.vector(suite, i % 3, hashlib.sha256(PREFIX + b"digest/" + bytes([i])).digest())
                   for i in range(16)]
        dump(OUT / name, {"vectors": vectors})
        suites.append(vectors)
        hashes[name] = hashlib.sha256((OUT / name).read_bytes()).hexdigest()
    assert {math.ceil(v["draws"] / 68) for v in suites[0]} >= {8, 9}
    boundary_file = OUT / "boundary_vectors.json"
    dump(boundary_file, boundaries(ref, suites[0]))
    hashes[boundary_file.name] = hashlib.sha256(boundary_file.read_bytes()).hexdigest()
    dump(OUT / "MANIFEST.json", dict(
        generation="python3 scripts/gen_falcon_vectors.py",
        glauxGeneration="python3 scripts/gen_glaux_vectors.py",
        parameters=dict(n=N, q=Q, psi=PSI, betaSquared=BOUND, publicKeyOrder="psi^(2*rev9(i)+1), standard residues, uint16 BE"),
        falconSource=dict(archive=ARCHIVE + ".zip", sha256=ARCHIVE_HASH, url="https://falcon-sign.info/Falcon-impl-20211101.zip",
                          mirror="https://github.com/lazer-crypto/lazer/blob/b958e247a2fdb9593b3c25c9603c6c5305c19420/third_party/Falcon-impl-20211101.zip",
                          gitBlob="3706a7d67dcbeb26e05df5754d2e778e03d57d6e", floatingPoint="FALCON_FPEMU=1"),
        suite1="Public seeded KATs generated and verified with the unmodified official Round-3 C reference, FALCON_SIG_PADDED. Message is the 32-byte digest.",
        suite2="Glaux Keccak-256(nonce40 || digest32 || uint32BE(i)), i starts at zero. Python hash-to-point, original C sign_dyn sampler.",
        upstreamComparison=dict(commit=ETHFALCON, source="https://github.com/ZKNoxHQ/ETHFALCON/blob/" + ETHFALCON + "/pythonref/keccak_prng.py",
                                transcript="Keccak-256(Keccak-256(salt || message) || uint64BE(i)). Incompatible with Glaux suite 2."),
        boundaries="Signed suite-1 rows exercise 8 and 9 permutations. The tenth SHAKE block and synthetic 101-rejection stream are separate component vectors; no 10-block signature KAT is claimed.",
        sha256=hashes))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-zip", type=Path, default=ROOT / "scripts" / "reference" / (ARCHIVE + ".zip"))
    parser.add_argument("--sign", type=Path, metavar="REQUESTS_JSON")
    args = parser.parse_args()
    if keccak256_short(bytes(range(76))).hex() != "73f7c43d64b877a25614f8b8dfbd31ed4f0f22b97e0236d2a2070774434ca3a1":
        raise ValueError("Keccak-256 failed known-answer check")
    cache = ROOT / "cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        ref = Reference(build_reference(args.reference_zip, Path(tmp)))
        if args.sign:
            requests = json.loads(args.sign.read_text())
            rows = [ref.vector(r["suite"], r["seat"], bytes.fromhex(r["digest32"].removeprefix("0x")))
                    for r in requests]
            print(json.dumps({"vectors": rows}))
        else:
            generate(ref)


if __name__ == "__main__":
    main()
