"""Reproduce the singleton vectors using public fixtures, a C compiler and OpenSSL 3.5+."""
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

from gen_falcon_vectors import OUT, ROOT, Reference, build_reference, hx


def signing_output(test):
    return subprocess.check_output(
        ["forge", "test", "--offline", "--color", "never", "--match-path", "test/CompactModuleV2.t.sol",
         "--match-test", test, "-vv"], cwd=ROOT, text=True)


def sign_reserve(output, directory):
    """Sign the four reserve proofs using deterministic public OpenSSL fixture seeds."""
    requests = sorted(re.findall(r"Reserve ([12])/([0-3]): (0x[0-9a-f]{64})", output))
    if [(s, i) for s, i, _ in requests] != [(str(s), str(i)) for s in (1, 2) for i in range(4)]:
        raise ValueError("Incomplete reserve proof requests")
    proofs = {"s1": bytearray(), "s2": bytearray()}
    for suite, i, digest in requests:
        seat = int(i)
        seed = hashlib.shake_256(b"Glaux public singleton reserve fixture/" + bytes([seat])).hexdigest(48)
        key_path = directory / "fixture.der"
        message_path = directory / "message"
        subprocess.run(["openssl", "genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-pkeyopt",
                        "hexseed:" + seed, "-outform", "DER", "-out", key_path], check=True)
        public = subprocess.check_output(["openssl", "pkey", "-in", key_path, "-inform", "DER",
                                         "-pubout", "-outform", "DER"])[-32:]
        message_path.write_bytes(bytes.fromhex(digest[2:]))
        signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-in", message_path,
                                            "-inkey", key_path, "-keyform", "DER", "-pkeyopt", "deterministic:1"])
        if len(signature) != 7856:
            raise ValueError("Unexpected reserve signature length")
        proofs["s" + suite].extend(bytes([seat]) + public + signature)
    return {suite: hx(proof) for suite, proof in proofs.items()}


def main():
    target = OUT / "singleton_kats.json"
    previous = target.read_bytes() if target.exists() else None
    cache = ROOT / "cache"
    cache.mkdir(exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            ref = Reference(build_reference(ROOT / "scripts/reference/Falcon-impl-20211101.zip", Path(tmp)))
            fixtures = {"fourthNtt1024": hx(ref.key(3)[3]), "vectors": {"s1": {}, "s2": {}}}
            for test, labels in [
                ("test_signingRequests", ("empty", "spend", "renewed", "nextEpoch", "message", "native", "second", "sponsored")),
                ("test_counterfactualSigningRequests", ("birthOp",)),
            ]:
                # The counterfactual op signs initCode containing the first pass's empty spend.
                target.write_text(json.dumps(fixtures, indent=2) + "\n")
                output = signing_output(test)
                rows = sorted(re.findall(r"Singleton ([12])/([A-Za-z]+)/([01]): (0x[0-9a-f]{64})", output))
                if test == "test_signingRequests":
                    fixtures["proofs"] = sign_reserve(output, Path(tmp))
                expected = sorted((str(s), label, str(i)) for s in (1, 2) for label in labels for i in (0, 1))
                if [row[:3] for row in rows] != expected:
                    raise ValueError(f"Incomplete signing requests for {test}")
                for suite, label, seat, digest in rows:
                    row = ref.vector(int(suite), int(seat), bytes.fromhex(digest[2:]))
                    fixtures["vectors"]["s" + suite].setdefault(label, []).append(row["sig666"])
            target.write_text(json.dumps(fixtures, indent=2) + "\n")
    except BaseException:
        if previous is None:
            target.unlink(missing_ok=True)
        else:
            target.write_bytes(previous)
        raise


if __name__ == "__main__":
    main()
