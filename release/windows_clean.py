"""Build a separate Windows distribution from a verified portable release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED

import portable_runtime

GATEWAY = Path(__file__).resolve().parents[1] / "gateway"
ROOT = "WorkBuddy2API/"
EXE = "WorkBuddy2API.exe"


def build(source, sha256, output, arch="amd64"):
    try:
        runtime = portable_runtime.runtime_spec(arch)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    arch = runtime["arch"]
    if source.resolve() == output.resolve():
        raise ValueError("use a separate output file")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp, source.open("rb") as raw:
        if hashlib.sha256(raw.read()).hexdigest() != sha256.lower():
            raise ValueError("portable ZIP checksum mismatch")
        raw.seek(0)
        # Go runs in gateway/, even when --out is relative to the caller.
        binary = Path(tmp).resolve() / EXE
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=false",
                        "-ldflags=-s -w -buildid=", "-o", str(binary), "./cmd/wb-portable"],
                       cwd=GATEWAY, env=dict(os.environ, GOOS="windows", GOARCH=arch,
                                            CGO_ENABLED="0", GOTOOLCHAIN="local"), check=True)
        dest = Path(tmp) / "clean.zip"
        with ZipFile(raw) as src, ZipFile(dest, "w", ZIP_DEFLATED) as out:
            manifest = json.loads(src.read("release-manifest.json"))
            if manifest["root"] != "wb-proxy" or manifest["name"] != "workbuddy2api-hub":
                raise ValueError("unsupported portable layout")
            # Older x64 archives predate runtime.arch; new ARM64 archives must
            # declare it so an x64 Python tree can never be relabelled as ARM64.
            if manifest.get("runtime", {}).get("arch", "amd64") != arch:
                raise ValueError("portable runtime architecture does not match --arch")
            for path in ("wb_upgrade.py", "wb_proxy.py", "python/python.exe",
                         "bin/wb-gateway-windows-%s.exe" % arch,
                         "bin/wb-tls-bridge-windows-%s.exe" % arch):
                src.getinfo("wb-proxy/" + path)
            out.write(binary, ROOT + EXE)
            out.writestr(ROOT + "data/", b"")
            for item in src.infolist():
                name = item.filename
                if (name != "release-manifest.json" and not name.startswith("wb-proxy/")) or (
                        ".." in name.split("/") or chr(92) in name or ":" in name):
                    raise ValueError("unexpected portable entry: " + name)
                out.writestr(ROOT + "internal/" + name, src.read(item))
        os.replace(dest, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--arch", choices=sorted(portable_runtime.RUNTIME_TARGETS), default="amd64")
    args = parser.parse_args()
    build(args.source, args.sha256, args.out, arch=args.arch)
