#!/usr/bin/env python3
"""Vendor the subset of Gateway API v1.2.1 the independent corpus uses, from the pinned release tarball.

Writes data/independent/upstream/gateway-api-v1.2.1/ and its UPSTREAM_SHA256SUMS. The tarball digest is checked
before anything is extracted. With --check, verifies the vendored files against UPSTREAM_SHA256SUMS and exits.
"""
from __future__ import annotations

import hashlib
import io
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "data" / "independent" / "upstream" / "gateway-api-v1.2.1"
URL = "https://github.com/kubernetes-sigs/gateway-api/archive/refs/tags/v1.2.1.tar.gz"
TARBALL_SHA256 = "502459c419d2655c2c5b2eb86de63c9bce723793d16b9ac0f39cf455c579ad2a"
PREFIX = "gateway-api-1.2.1/"
KEEP_DIRS = ("conformance/tests/",)
KEEP_FILES = ("LICENSE", "conformance/base/manifests.yaml", "conformance/utils/suite/suite.go",
              "conformance/utils/kubernetes/certificate.go", "apis/v1/shared_types.go", "apis/v1/gateway_types.go",
              "apis/v1/httproute_types.go", "config/crd/standard/gateway.networking.k8s.io_gatewayclasses.yaml",
              "config/crd/standard/gateway.networking.k8s.io_gateways.yaml",
              "config/crd/standard/gateway.networking.k8s.io_httproutes.yaml",
              "config/crd/standard/gateway.networking.k8s.io_referencegrants.yaml",
              "config/crd/standard/gateway.networking.k8s.io_grpcroutes.yaml")


def wanted(rel: str) -> bool:
    if rel in KEEP_FILES:
        return True
    return any(rel.startswith(d) for d in KEEP_DIRS) and rel.count("/") == 2 and \
        (rel.endswith(".yaml") or rel.endswith(".go")) and \
        (Path(rel).name.startswith("httproute-") or Path(rel).name.startswith("gateway-"))


def sums_file() -> Path:
    return DEST / "UPSTREAM_SHA256SUMS"


def check() -> int:
    bad = 0
    for line in sums_file().read_text().splitlines():
        digest, rel = line.split("  ", 1)
        if hashlib.sha256((DEST / rel).read_bytes()).hexdigest() != digest:
            print(f"changed: {rel}")
            bad += 1
    print(f"upstream check: {bad} changed file(s)")
    return 1 if bad else 0


def main() -> int:
    if "--check" in sys.argv:
        return check()
    data = urllib.request.urlopen(URL, timeout=60).read()
    if hashlib.sha256(data).hexdigest() != TARBALL_SHA256:
        sys.exit("tarball digest does not match the pinned value")
    lines = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for m in tar.getmembers():
            if not m.isfile() or not m.name.startswith(PREFIX):
                continue
            rel = m.name[len(PREFIX):]
            if not wanted(rel):
                continue
            body = tar.extractfile(m).read()
            out = DEST / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(body)
            lines.append(f"{hashlib.sha256(body).hexdigest()}  {rel}")
    sums_file().write_text("\n".join(sorted(lines, key=lambda x: x.split("  ")[1])) + "\n")
    print(f"vendored {len(lines)} files from {URL}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
