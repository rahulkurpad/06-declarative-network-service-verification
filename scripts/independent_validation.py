#!/usr/bin/env python3
"""Compare the reference semantics and four rules with independent oracles; write results/summary/independent_validation.json.

S1  match algebra: closed-form covers/intersects against set inclusion over an enumerated request universe.
S2  policy decisions: bucket index against a linear scan.
S3  certificate names: host_matches_pattern against OpenSSL hostname verification (in-memory TLS handshake).
S4  corpus: DP001 against networkx, RT001 against brute-force dead routes, DP004/PL004 against a linear-scan policy.
The oracles do not check the fault model. Operators, expected rule ids and labels stay the author's.
"""
from __future__ import annotations

import csv
import datetime as dt
import json
import random
import ssl
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from nstl import oracle as O  # noqa: E402
from nstl import semantics as S  # noqa: E402
from nstl.generator import generate  # noqa: E402
from nstl.mutation import OPERATORS, apply, seed_for  # noqa: E402
from nstl.verifier import verify  # noqa: E402

OUT = ROOT / "results" / "summary"
RAW = ROOT / "results" / "raw"
HOSTS = [None, "a.example.test", "b.example.test", "*.example.test", "*.a.example.test", "x.a.example.test"]
PATHS = [None, "/", "/a", "/a/b", "/ab", "/b"]
METHOD_SETS = [None, ("GET",), ("GET", "HEAD"), ("POST",), ("GET", "POST", "PUT")]


def s1(rng: random.Random, n: int = 20000) -> dict:
    bad, cov_true, int_true = [], 0, 0
    for _ in range(n):
        a = {"host": rng.choice(HOSTS), "path_prefix": rng.choice(PATHS), "methods": rng.choice(METHOD_SETS)}
        b = {"host": rng.choice(HOSTS), "path_prefix": rng.choice(PATHS), "methods": rng.choice(METHOD_SETS)}
        u = O.universe_for([a, b])
        c1, c2 = S.match_covers(a, b), O.covers(a, b, u)
        i1, i2 = S.match_intersects(a, b), O.intersects(a, b, u)
        cov_true += c2
        int_true += i2
        if c1 != c2 or i1 != i2:
            bad.append({"a": a, "b": b, "semantics": [c1, i1], "oracle": [c2, i2]})
    return {"pairs": n, "covers_true": cov_true, "intersects_true": int_true, "disagreements": len(bad),
            "examples": bad[:5]}


def s2(rng: random.Random, n: int = 20000) -> dict:
    names, bad = ["s1", "s2", "s3"], 0
    for _ in range(n):
        pol = [{"name": f"r{i}", "priority": rng.randint(1, 4), "effect": rng.choice(["allow", "deny"]),
                "src": rng.choice(names + ["*"]), "dst": rng.choice(names + ["*"]), "port": rng.choice([80, 443, "*"])}
               for i in range(rng.randint(0, 6))]
        dflt = rng.choice(["allow", "deny"])
        idx = S.PolicyIndex(pol, dflt)
        src, dst, port = rng.choice(names), rng.choice(names), rng.choice([80, 443, 8080])
        if idx.decide(src, dst, port) != O.decide(pol, src, dst, port, dflt):
            bad += 1
    return {"cases": n, "disagreements": bad}


def _cert(pattern: str, key) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nstl-test")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(pattern)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


def _handshake(pem: bytes, key_pem: bytes, host: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as d:
        cp, kp = Path(d, "c.pem"), Path(d, "k.pem")
        cp.write_bytes(pem)
        kp.write_bytes(key_pem)
        srv = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv.load_cert_chain(str(cp), str(kp))
    cli = ssl.create_default_context(cadata=pem.decode())
    cli.verify_flags &= ~ssl.VERIFY_X509_STRICT
    ci, co, si, so = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    c = cli.wrap_bio(ci, co, server_hostname=host)
    s = srv.wrap_bio(si, so, server_side=True)
    for _ in range(20):
        for side in (c, s):
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLCertVerificationError as e:
                return False, e.verify_message
        ci.write(so.read())
        si.write(co.read())
        try:
            c.getpeercert()
            if c.cipher() and s.cipher() and not _pending(c):
                return True, "ok"
        except ValueError:
            pass
    return False, "no handshake"


def _pending(c) -> bool:
    return False


def s3() -> dict:
    key = ec.generate_private_key(ec.SECP256R1())
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    patterns = ["a.example.test", "*.example.test", "*.a.example.test", "web.svc.local", "*.svc.local"]
    hosts = ["a.example.test", "b.example.test", "x.a.example.test", "example.test", "y.x.a.example.test",
             "web.svc.local", "api.svc.local", "a.b.svc.local", "svc.local", "A.EXAMPLE.TEST"]
    cases, bad, reasons = 0, [], {}
    for p in patterns:
        pem = _cert(p, key)
        for h in hosts:
            ok, why = _handshake(pem, key_pem, h)
            cases += 1
            if not ok:
                reasons[why] = reasons.get(why, 0) + 1
            mine = S.host_matches_pattern(p, h)
            if mine != ok:
                bad.append({"pattern": p, "host": h, "semantics": mine, "openssl": ok, "reason": why})
    return {"cases": cases, "openssl_version": ssl.OPENSSL_VERSION, "disagreements": len(bad),
            "examples": bad[:10], "failure_reasons": reasons}


def corpus():
    for i in range(50):
        bid, seed, size = f"base-{i:03d}", 1000 + i, [12, 20, 30, 45, 60][i % 5]
        base = generate(seed, size)
        yield bid, "clean", "CLEAN", base
        for op in OPERATORS:
            for rep in range(2):
                r = apply(base, op, seed_for(bid, op.id, rep))
                if r is not None:
                    yield bid, ("benign" if op.benign else "gap" if op.cls == "GP" else "single"), op.id, r[0]


def s4() -> dict:
    seen, n = set(), 0
    dp = {"docs": 0, "disagree": 0}
    rt = {"listeners": 0, "equal": 0, "oracle_extra": 0, "verifier_extra": 0, "oracle_extra_ops": {}}
    pl = {"docs": 0, "dp004_disagree": 0, "pl004_disagree": 0}
    rows = []
    for bid, kind, op, doc in corpus():
        key = (kind, json.dumps(doc, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        n += 1
        f = verify(doc)
        rules = {}
        for x in f:
            rules.setdefault(x.rule, []).append(x.path)
        dp["docs"] += 1
        if ("DP001" in rules) != O.has_dependency_cycle(doc["services"]):
            dp["disagree"] += 1
            rows.append([bid, kind, op, "DP001", "", ""])
        for lb in doc["load_balancers"]:
            for li in lb["listeners"]:
                base = f"{lb['name']}/{li['name']}"
                mine = {p.split("/")[-1] for p in rules.get("RT001", []) if p.startswith(base + "/")}
                theirs = O.dead_routes(li["routes"])
                rt["listeners"] += 1
                if mine == theirs:
                    rt["equal"] += 1
                else:
                    if theirs - mine:
                        rt["oracle_extra"] += 1
                        rt["oracle_extra_ops"][op] = rt["oracle_extra_ops"].get(op, 0) + 1
                        rows.append([bid, kind, op, "RT001", base, ";".join(sorted(theirs - mine))])
                    if mine - theirs:
                        rt["verifier_extra"] += 1
                        rows.append([bid, kind, op, "RT001-fp", base, ";".join(sorted(mine - theirs))])
        dep, lbm = O.denied_flows(doc)
        pl["docs"] += 1
        pl["dp004_disagree"] += dep != set(rules.get("DP004", []))
        pl["pl004_disagree"] += lbm != set(rules.get("PL004", []))
    with open(RAW / "independent_disagreements.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["base", "kind", "op", "check", "where", "routes"])
        w.writerows(rows)
    return {"documents": n, "DP001_vs_networkx": dp, "RT001_vs_bruteforce": rt, "policy_vs_linear_scan": pl}


def main() -> None:
    rng = random.Random(20260101)
    res = {"S1_match_algebra": s1(rng), "S2_policy_decision": s2(rng), "S3_openssl_hostname": s3(),
           "S4_corpus": s4()}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "independent_validation.json").write_text(json.dumps(res, indent=2, sort_keys=True) + "\n")
    print(json.dumps(res, indent=1)[:4000])


if __name__ == "__main__":
    main()
