"""A throwaway local Kubernetes API server for server-side dry-run admission of Gateway API objects.

etcd and kube-apiserver bind to 127.0.0.1 on free ports, authentication is a random static token held only in a
temporary kubeconfig, and both processes and their data directory are removed on exit. No controller runs, so the
server applies only CRD structural (OpenAPI) validation and CEL validation rules. Dry-run requests write nothing.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Admission:
    def __init__(self, tools: Path):
        self.tools = tools
        self.dir = Path(tempfile.mkdtemp(prefix="kadm-"))
        self.procs: list[subprocess.Popen] = []
        self.kubeconfig = self.dir / "kubeconfig"

    def __enter__(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        (self.dir / "sa.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                            serialization.PrivateFormat.TraditionalOpenSSL,
                                                            serialization.NoEncryption()))
        (self.dir / "sa.pub").write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        token = secrets.token_hex(24)
        (self.dir / "tokens.csv").write_text(f"{token},evaluator,evaluator-uid,system:masters\n")
        os.chmod(self.dir / "tokens.csv", 0o600)
        ec, ep, ap = _free_port(), _free_port(), _free_port()
        log = open(self.dir / "server.log", "w")
        self.procs.append(subprocess.Popen(
            [str(self.tools / "etcd"), "--data-dir", str(self.dir / "etcd"),
             "--listen-client-urls", f"http://127.0.0.1:{ec}", "--advertise-client-urls", f"http://127.0.0.1:{ec}",
             "--listen-peer-urls", f"http://127.0.0.1:{ep}", "--log-level", "error"], stdout=log, stderr=log))
        self.procs.append(subprocess.Popen(
            [str(self.tools / "kube-apiserver"), "--etcd-servers", f"http://127.0.0.1:{ec}",
             "--bind-address", "127.0.0.1", "--advertise-address", "127.0.0.1", "--secure-port", str(ap),
             "--cert-dir", str(self.dir / "certs"), "--token-auth-file", str(self.dir / "tokens.csv"),
             "--authorization-mode", "AlwaysAllow", "--anonymous-auth=false",
             "--service-account-issuer", "https://kubernetes.default.svc.cluster.local",
             "--service-account-key-file", str(self.dir / "sa.pub"),
             "--service-account-signing-key-file", str(self.dir / "sa.key"),
             "--service-cluster-ip-range", "10.0.0.0/24", "--disable-admission-plugins", "ServiceAccount"],
            stdout=log, stderr=log))
        self.kubeconfig.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "local",
            "clusters": [{"name": "local", "cluster": {"server": f"https://127.0.0.1:{ap}",
                                                       "insecure-skip-tls-verify": True}}],
            "users": [{"name": "evaluator", "user": {"token": token}}],
            "contexts": [{"name": "local", "context": {"cluster": "local", "user": "evaluator"}}]}))
        os.chmod(self.kubeconfig, 0o600)
        for _ in range(120):
            r = self.kubectl(["get", "--raw", "/readyz"], check=False)
            if r.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("kube-apiserver did not become ready; see the server log in " + str(self.dir))
        return self

    def __exit__(self, *exc):
        for p in reversed(self.procs):
            p.terminate()
        for p in self.procs:
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(self.dir, ignore_errors=True)

    def kubectl(self, args: list[str], stdin: str | None = None, check: bool = True):
        r = subprocess.run([str(self.tools / "kubectl"), "--kubeconfig", str(self.kubeconfig), *args],
                           input=stdin, capture_output=True, text=True, timeout=120)
        if check and r.returncode != 0:
            raise RuntimeError(f"kubectl {' '.join(args[:3])} failed: {r.stderr[:400]}")
        return r

    def dry_run(self, obj: dict) -> tuple[bool, str]:
        r = self.kubectl(["create", "--dry-run=server", "-o", "name", "-f", "-"], stdin=json.dumps(obj), check=False)
        return r.returncode == 0, (r.stderr or "").strip()
