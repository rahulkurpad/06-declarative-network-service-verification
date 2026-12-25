"""Loading Gateway API manifests and the few pieces of Gateway API semantics the translator needs."""
from __future__ import annotations

import copy
import hashlib

import yaml

GATEWAY_CLASS = "conformance"
GW_GROUP = "gateway.networking.k8s.io"
NAMESPACED = {"Gateway", "HTTPRoute", "Service", "Secret", "ReferenceGrant", "Deployment", "ConfigMap",
              "EndpointSlice", "GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute"}


def load_docs(text: str) -> list[dict]:
    """Parse a multi-document manifest, fill the conformance GatewayClass placeholder and drop empty documents."""
    text = text.replace("{GATEWAY_CLASS_NAME}", GATEWAY_CLASS)
    return [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]


def dump_docs(docs: list[dict]) -> str:
    return yaml.safe_dump_all(docs, sort_keys=False, explicit_start=True)


def ns_of(obj: dict) -> str:
    return (obj.get("metadata") or {}).get("namespace") or "default"


def key(obj: dict) -> str:
    kind = obj.get("kind", "?")
    name = (obj.get("metadata") or {}).get("name", "?")
    return f"{kind}/{ns_of(obj)}/{name}" if kind in NAMESPACED else f"{kind}/{name}"


def doc_hash(docs: list[dict]) -> str:
    return hashlib.sha256(dump_docs(docs).encode()).hexdigest()


def clone(docs: list[dict]) -> list[dict]:
    return copy.deepcopy(docs)


def is_wild(h: str) -> bool:
    return h.startswith("*.")


def _wild_covers(w: str, h: str) -> bool:
    """Gateway API wildcard: `*.example.com` matches any host with one or more labels in front of `.example.com`."""
    return h.endswith(w[1:]) and len(h) > len(w) - 1


def hostname_intersection(listener: str | None, route: str | None) -> str | None:
    """Effective host name of a route host name on a listener, or None when they do not intersect.

    Follows the HTTPRoute `hostnames` documentation of Gateway API v1.2.1: an absent listener host name matches every
    route host name, and a wildcard on either side matches one or more labels. The more specific name is returned.
    An empty string means "any host" (both sides absent).
    """
    if listener is None and route is None:
        return ""
    if listener is None:
        return route
    if route is None:
        return listener
    lw, rw = is_wild(listener), is_wild(route)
    if not lw and not rw:
        return route if route == listener else None
    if lw and not rw:
        return route if _wild_covers(listener, route) else None
    if rw and not lw:
        return listener if _wild_covers(route, listener) else None
    if route.endswith(listener[1:]):
        return route
    if listener.endswith(route[1:]):
        return listener
    return None
