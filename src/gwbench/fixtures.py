"""TLS Secrets that the Gateway API v1.2.1 conformance suite creates at run time, rebuilt the same way.

`conformance/utils/suite/suite.go` (lines 356 to 363) creates four self-signed RSA-2048 certificates valid for 365
days with the subject alternative names below, before any test runs. They are not in the manifests, so a checker that
reads only the manifests would see dangling certificate references. They are generated fresh for every evaluation and
never stored, because they carry private keys.
"""
from __future__ import annotations

import base64
import datetime as dt

REFERENCE_DATE = dt.date(2026, 12, 24)
REFERENCE_DAY = (REFERENCE_DATE - dt.date(1970, 1, 1)).days

RUNTIME_SECRETS = [
    ("gateway-conformance-web-backend", "certificate", ["*"]),
    ("gateway-conformance-infra", "tls-validity-checks-certificate", ["*", "*.org"]),
    ("gateway-conformance-infra", "tls-passthrough-checks-certificate", ["abc.example.com"]),
    ("gateway-conformance-app-backend", "tls-passthrough-checks-certificate", ["abc.example.com"]),
]


def _cert(hosts: list[str]) -> tuple[bytes, bytes]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "default"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Acme Co")])
    start = dt.datetime.combine(REFERENCE_DATE, dt.time(), tzinfo=dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start)
            .not_valid_after(start + dt.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=False)
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def runtime_secrets() -> list[dict]:
    out = []
    for ns, name, hosts in RUNTIME_SECRETS:
        crt, k = _cert(hosts)
        out.append({"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
                    "metadata": {"name": name, "namespace": ns},
                    "data": {"tls.crt": base64.b64encode(crt).decode(), "tls.key": base64.b64encode(k).decode()}})
    return out
