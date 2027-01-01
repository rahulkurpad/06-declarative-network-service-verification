"""Schema layer: structural defaulting and OpenAPI validation against the vendored Gateway API v1.2.1 CRDs.

The API server decodes an object, rejects unknown fields (kubectl's default strict field validation), applies the
schema defaults, validates the OpenAPI schema and then evaluates the CEL rules. This module does the first three
steps for the Gateway API kinds; `cel.py` does the last one on the defaulted object. Only `spec` and `metadata` are
checked: status is not part of a create request. Core kinds (Service, Secret, Namespace) are not validated.
"""
from __future__ import annotations

import copy
import re
from functools import lru_cache
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

from .model import GW_GROUP, Finding, group_of, key

CRD_DIR = Path(__file__).resolve().parents[2] / "data" / "independent" / "upstream" / "gateway-api-v1.2.1" / \
    "config" / "crd" / "standard"
KEEP = {"type", "properties", "required", "items", "enum", "pattern", "minimum", "maximum", "minLength", "maxLength",
        "minItems", "maxItems", "maxProperties", "oneOf", "anyOf", "not", "additionalProperties"}
DNS_SUBDOMAIN = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")
DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")


@lru_cache(maxsize=1)
def crds() -> dict[tuple[str, str, str], dict]:
    """(group, version, kind) -> openAPIV3Schema, for every served version of every vendored standard CRD."""
    out = {}
    for f in sorted(CRD_DIR.glob("*.yaml")):
        d = yaml.safe_load(f.read_text())
        kind, group = d["spec"]["names"]["kind"], d["spec"]["group"]
        for v in d["spec"]["versions"]:
            if v.get("served"):
                out[(group, v["name"], kind)] = v["schema"]["openAPIV3Schema"]
    return out


def schema_for(obj: dict) -> dict | None:
    av = obj.get("apiVersion") or ""
    if group_of(av) != GW_GROUP:
        return None
    return crds().get((GW_GROUP, av.split("/")[-1], obj.get("kind")))


def _strict(s):
    """openAPIV3Schema -> JSON Schema; objects with declared properties reject unknown fields."""
    if isinstance(s, list):
        return [_strict(x) for x in s]
    if not isinstance(s, dict):
        return s
    out = {}
    for k, v in s.items():
        if k not in KEEP:
            continue
        if k == "properties":
            out[k] = {pk: _strict(pv) for pk, pv in v.items()}
        elif k in ("items", "not", "additionalProperties") and isinstance(v, dict):
            out[k] = _strict(v)
        elif k in ("oneOf", "anyOf"):
            out[k] = [_strict(x) for x in v]
        else:
            out[k] = v
    if s.get("type") == "object" and "properties" in s and "additionalProperties" not in s:
        out["additionalProperties"] = False
    return out


@lru_cache(maxsize=16)
def _validator(gvk: tuple[str, str, str]) -> Draft202012Validator:
    s = copy.deepcopy(crds()[gvk])
    s["properties"].pop("status", None)
    s["properties"]["metadata"] = {"type": "object"}
    return Draft202012Validator(_strict(s))


def apply_defaults(schema: dict, value):
    """Fill every absent field that has a schema default, top-down, and descend into the result."""
    if isinstance(value, dict) and schema.get("type") == "object":
        for prop, ps in (schema.get("properties") or {}).items():
            if prop not in value and "default" in ps:
                value[prop] = copy.deepcopy(ps["default"])
            if prop in value:
                apply_defaults(ps, value[prop])
    elif isinstance(value, list) and schema.get("type") == "array" and isinstance(schema.get("items"), dict):
        for x in value:
            apply_defaults(schema["items"], x)
    return value


def defaulted(obj: dict) -> dict:
    s = schema_for(obj)
    o = copy.deepcopy(obj)
    if s is not None:
        apply_defaults(s, o)
        o.pop("status", None)
    return o


def _list_keys(schema: dict, value, path: str, out: list):
    if isinstance(value, dict) and schema.get("type") == "object":
        for prop, ps in (schema.get("properties") or {}).items():
            if prop in value:
                _list_keys(ps, value[prop], f"{path}.{prop}", out)
    elif isinstance(value, list) and schema.get("type") == "array":
        lt = schema.get("x-kubernetes-list-type")
        if lt == "map":
            ks = schema.get("x-kubernetes-list-map-keys") or []
            seen = set()
            for x in value:
                if isinstance(x, dict):
                    k = tuple(str(x.get(f)) for f in ks)
                    if k in seen:
                        out.append((path, f"duplicate value for list key {ks}: {k}"))
                    seen.add(k)
        elif lt == "set":
            seen = []
            for x in value:
                if x in seen:
                    out.append((path, f"duplicate value in set: {x!r}"))
                seen.append(x)
        items = schema.get("items")
        if isinstance(items, dict):
            for i, x in enumerate(value):
                _list_keys(items, x, f"{path}[{i}]", out)


def check(obj: dict) -> list[Finding]:
    s = schema_for(obj)
    if s is None:
        return []
    k = key(obj)
    out = []
    md = obj.get("metadata") or {}
    name, ns = md.get("name"), md.get("namespace")
    if not isinstance(name, str) or len(name) > 253 or not DNS_SUBDOMAIN.match(name):
        out.append(Finding("GS003", k, "metadata.name", f"name {name!r} is not a DNS subdomain"))
    if ns is not None and (not isinstance(ns, str) or len(ns) > 63 or not DNS_LABEL.match(ns)):
        out.append(Finding("GS003", k, "metadata.namespace", f"namespace {ns!r} is not a DNS label"))
    o = defaulted(obj)
    gvk = (GW_GROUP, obj["apiVersion"].split("/")[-1], obj["kind"])
    for err in _validator(gvk).iter_errors(o):
        out.append(Finding("GS001", k, "." + ".".join(str(p) for p in err.absolute_path), err.message[:200]))
    dup: list = []
    _list_keys(s, o, "", dup)
    out += [Finding("GS002", k, p, m) for p, m in dup]
    return out
