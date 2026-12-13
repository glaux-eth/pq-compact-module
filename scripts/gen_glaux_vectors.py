"""Re-sign the two enrolled v0.5.0 fixtures after a verifier or module bytecode change."""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "test" / "vectors" / "falcon512" / "glaux_kats.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-zip", type=Path)
    args = parser.parse_args()
    log = subprocess.check_output(
        ["forge", "test", "--offline", "--color", "never", "-vv", "--match-path", "test/FalconGlaux.t.sol",
         "--match-test", "test_signingDigests"], cwd=ROOT, text=True,
    )
    pairs = sorted(re.findall(r"Falcon request ([12])/([0-3]): (0x[0-9a-f]{64})", log))
    expected = [(str(s), str(i)) for s in (1, 2) for i in range(4)]
    if [(s, i) for s, i, _ in pairs] != expected:
        raise ValueError(f"Missing enrollment digests in Forge output\n{log}")
    requests = [dict(suite=int(s), seat=int(i) % 2, digest32=d) for s, i, d in pairs]
    cache = ROOT / "cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        path = Path(tmp) / "requests.json"
        path.write_text(json.dumps(requests))
        cmd = [sys.executable, "scripts/gen_falcon_vectors.py", "--sign", str(path)]
        if args.reference_zip:
            cmd += ["--reference-zip", str(args.reference_zip.resolve())]
        signed = json.loads(subprocess.check_output(cmd, cwd=ROOT))
    vectors = []
    for request, vector in zip(requests, signed["vectors"], strict=True):
        if request["digest32"] != vector["digest32"] or request["seat"] != vector["seat"]:
            raise ValueError("Signed vector does not match enrollment request")
        vectors.append({**request, "sig666": vector["sig666"]})
    OUT.write_text(json.dumps({"vectors": vectors}, indent=2) + "\n")


if __name__ == "__main__":
    main()
