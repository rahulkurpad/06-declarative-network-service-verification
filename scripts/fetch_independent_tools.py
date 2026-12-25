#!/usr/bin/env python3
"""Download the two external checkers used on the independent corpus into .tools/ (not committed).

- Kubernetes envtest binaries v1.31.0 (kube-apiserver, etcd, kubectl) from kubernetes-sigs/controller-tools. The API
  server is used only for server-side dry-run admission (CRD OpenAPI schema and CEL rules).
- Envoy Gateway egctl v1.2.1, an open-source Gateway API implementation; `egctl x translate` computes Gateway and
  HTTPRoute status offline.

Digests are pinned for darwin-arm64, the platform the reported results were produced on. On other platforms the
download is refused unless ALLOW_UNPINNED=1, and then the digest is printed so it can be recorded.
"""
from __future__ import annotations

import hashlib
import io
import os
import platform
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / ".tools"
PINNED = {
    ("envtest", "darwin-arm64"): "9f2d49e16368aa278adaf3802c7f3a3ca73560345e2634f9af13844a3936dc5b",
    ("egctl", "darwin-arm64"): "a0dadf3fa7fb1d3837f5a0289aa56f5126d90e95134e0dcd299305330b0f1db5",
}


def plat() -> str:
    osn = {"Darwin": "darwin", "Linux": "linux"}[platform.system()]
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64"}[platform.machine()]
    return f"{osn}-{arch}"


def urls(p: str) -> dict:
    osn, arch = p.split("-")
    return {"envtest": f"https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v1.31.0/"
                       f"envtest-v1.31.0-{p}.tar.gz",
            "egctl": f"https://github.com/envoyproxy/gateway/releases/download/v1.2.1/egctl_v1.2.1_{osn}_{arch}.tar.gz"}


def main() -> int:
    p = plat()
    TOOLS.mkdir(exist_ok=True)
    for name, url in urls(p).items():
        data = urllib.request.urlopen(url, timeout=120).read()
        digest = hashlib.sha256(data).hexdigest()
        want = PINNED.get((name, p))
        if want is None and os.environ.get("ALLOW_UNPINNED") != "1":
            sys.exit(f"{name}: no pinned digest for {p}; rerun with ALLOW_UNPINNED=1 and record {digest}")
        if want is not None and digest != want:
            sys.exit(f"{name}: digest {digest} does not match the pinned {want}")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for m in tar.getmembers():
                base = Path(m.name).name
                if m.isfile() and base in ("kube-apiserver", "etcd", "kubectl", "egctl"):
                    out = TOOLS / base
                    out.write_bytes(tar.extractfile(m).read())
                    out.chmod(0o755)
        print(f"{name}: {url} sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
