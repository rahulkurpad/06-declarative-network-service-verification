"""Findings, the rule table, and an index over a set of Kubernetes objects."""
from __future__ import annotations

from dataclasses import dataclass

GW_GROUP = "gateway.networking.k8s.io"
NAMESPACED = {"Gateway", "HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute", "Service", "Secret",
              "ReferenceGrant", "ConfigMap", "Deployment", "EndpointSlice"}
S = "apis/v1/shared_types.go"
G = "apis/v1/gateway_types.go"
H = "apis/v1/httproute_types.go"
RG = "config/crd/standard/gateway.networking.k8s.io_referencegrants.yaml"

# id: (layer, upstream reason or message, what the rule checks, where the specification states it)
RULES: dict[str, tuple[str, str, str, str]] = {
    "GS001": ("schema", "OpenAPI", "object violates the OpenAPI schema of its CRD", "config/crd/standard/*.yaml"),
    "GS002": ("schema", "OpenAPI", "duplicate key in a list of type map or set", "config/crd/standard/*.yaml"),
    "GS003": ("schema", "OpenAPI", "metadata name or namespace is not a valid DNS name", "Kubernetes object names"),
    "GA001": ("admission", "CEL", "a CEL validation rule of the CRD evaluates to false", "config/crd/standard/*.yaml"),
    "GR001": ("refs", "RouteReasonInvalidKind", "backendRef names an unsupported group or kind", f"{S}:385"),
    "GR002": ("refs", "RouteReasonRefNotPermitted",
              "cross-namespace backendRef without a ReferenceGrant that permits it", f"{S}:380"),
    "GR003": ("refs", "RouteReasonBackendNotFound", "backendRef names a Service that does not exist", f"{S}:389"),
    "GR004": ("refs", "RouteReasonUnsupportedProtocol",
              "backend Service port declares an appProtocol an HTTPRoute cannot speak", f"{H}:1299"),
    "GR010": ("refs", "ListenerReasonInvalidCertificateRef",
              "certificateRef names an unsupported group or kind", f"{G}:1130"),
    "GR011": ("refs", "ListenerReasonRefNotPermitted",
              "cross-namespace certificateRef without a ReferenceGrant that permits it", f"{G}:1140"),
    "GR012": ("refs", "ListenerReasonInvalidCertificateRef", "certificateRef names a Secret that does not exist",
              f"{G}:1130"),
    "GR013": ("refs", "ListenerReasonInvalidCertificateRef",
              "certificateRef names a Secret that is not a well-formed kubernetes.io/tls Secret", f"{G}:1130"),
    "GT001": ("semantic", "ListenerReasonInvalidRouteKinds",
              "listener allowedRoutes.kinds names a kind its protocol cannot carry", f"{G}:1134"),
    "GT002": ("semantic", "ListenerReasonProtocolConflict",
              "two listeners share a port with protocols that are not distinct", f"{G}:1031"),
    "GT003": ("semantic", "ListenerReasonHostnameConflict",
              "two listeners share a port and protocol and have the same host name", f"{G}:1026"),
    "GT004": ("semantic", "Listener.TLS is required if the Protocol field is HTTPS",
              "HTTPS or TLS listener without TLS settings (field documentation; the CRD does not enforce it)",
              f"{G}:292"),
    "GT010": ("semantic", "RouteReasonNoMatchingParent",
              "parentRef names no Gateway, or a sectionName or port that matches no listener", f"{S}:336"),
    "GT011": ("semantic", "RouteReasonNotAllowedByListeners",
              "no selected listener admits the route's namespace and kind", f"{S}:326"),
    "GT012": ("semantic", "RouteReasonNoMatchingListenerHostname",
              "no admitting listener has a host name that intersects the route's host names", f"{S}:330"),
}
# Upstream condition types, for labels that accept any reason of one condition.
CONDITION = {
    "RouteReasonInvalidKind": "RouteResolvedRefs", "RouteReasonRefNotPermitted": "RouteResolvedRefs",
    "RouteReasonBackendNotFound": "RouteResolvedRefs", "RouteReasonUnsupportedProtocol": "RouteResolvedRefs",
    "ListenerReasonInvalidCertificateRef": "ListenerResolvedRefs", "ListenerReasonRefNotPermitted":
        "ListenerResolvedRefs", "ListenerReasonInvalidRouteKinds": "ListenerResolvedRefs",
    "ListenerReasonProtocolConflict": "ListenerConflicted", "ListenerReasonHostnameConflict": "ListenerConflicted",
    "RouteReasonNoMatchingParent": "RouteAccepted", "RouteReasonNotAllowedByListeners": "RouteAccepted",
    "RouteReasonNoMatchingListenerHostname": "RouteAccepted",
}


@dataclass(frozen=True)
class Finding:
    rule: str
    object: str          # Kind/namespace/name of the object that carries the condition
    path: str
    message: str

    @property
    def layer(self) -> str:
        return RULES[self.rule][0]

    @property
    def reason(self) -> str:
        return RULES[self.rule][1]


def ns_of(o: dict) -> str:
    return (o.get("metadata") or {}).get("namespace") or "default"


def name_of(o: dict) -> str:
    return (o.get("metadata") or {}).get("name") or ""


def key(o: dict) -> str:
    kind = o.get("kind", "?")
    return f"{kind}/{ns_of(o)}/{name_of(o)}" if kind in NAMESPACED else f"{kind}/{name_of(o)}"


def group_of(api_version: str) -> str:
    return api_version.split("/")[0] if "/" in (api_version or "") else ""


class Store:
    """Objects by kind and (namespace, name), plus namespace labels.

    Kubernetes sets the immutable label `kubernetes.io/metadata.name` on every Namespace, so it is added here even when
    the manifest does not carry it.
    """

    def __init__(self, docs: list[dict]):
        self.docs = docs
        self.by_kind: dict[str, dict[tuple[str, str], dict]] = {}
        self.ns_labels: dict[str, dict] = {}
        for o in docs:
            k = o.get("kind")
            if k == "Namespace":
                labels = dict((o.get("metadata") or {}).get("labels") or {})
                labels.setdefault("kubernetes.io/metadata.name", name_of(o))
                self.ns_labels[name_of(o)] = labels
                continue
            self.by_kind.setdefault(k, {})[(ns_of(o), name_of(o))] = o
        for o in docs:
            if o.get("kind") in NAMESPACED:
                self.ns_labels.setdefault(ns_of(o), {"kubernetes.io/metadata.name": ns_of(o)})

    def get(self, kind: str, ns: str, name: str) -> dict | None:
        return self.by_kind.get(kind, {}).get((ns, name))

    def all(self, kind: str) -> list[dict]:
        return list(self.by_kind.get(kind, {}).values())
