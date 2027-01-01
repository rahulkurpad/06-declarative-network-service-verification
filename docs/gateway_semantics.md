# The layered Gateway API checker (`src/gwsem/`)

`gwsem` checks Gateway, HTTPRoute, GRPCRoute (schema and admission only), ReferenceGrant and GatewayClass objects
against a subset of Gateway API v1.2.1, standard channel. It was written for revision 2 of the independent evaluation,
after the frozen run (R1) showed which upstream faults the NSTL route could not see. It does not implement the whole
specification and no result here should be read as a compliance claim.

It does not import `nstl` or `gwbench`. The v2 translator imports two of its functions (`admits`, `grant_permits`),
so route admission and grant matching are shared between the layered checker and what NSTL sees; a mistake there
would affect both.

## Layers

| Layer | Who enforces it upstream | What `gwsem` does | Rules |
| --- | --- | --- | --- |
| schema | API server, CRD OpenAPI schema | defaults the object, rejects unknown fields, validates the vendored CRD schema with `jsonschema`, checks list-map and set keys and metadata names | GS001-GS003 |
| admission | API server, CRD CEL rules | evaluates 58 of the 59 CEL messages through hand-written predicates placed where the CRD attaches them; the 59th (`Value is immutable`) applies to updates only | GA001 |
| refs | the controller, `ResolvedRefs` conditions | backendRef group, kind, existence, ReferenceGrant and appProtocol; certificateRef group, kind, ReferenceGrant, existence and Secret well-formedness | GR001-GR004, GR010-GR013 |
| semantic | the controller, `Accepted` and `Conflicted` conditions | listener route kinds, listener distinctness on a shared port, HTTPS/TLS listener without TLS, parentRef sectionName and port, allowedRoutes namespaces (Same, All, Selector) and kinds, host-name intersection | GT001-GT004, GT010-GT012 |
| runtime | the data plane | not in `gwsem`; the NSTL verifier reads the translated document (route precedence, redirect loops, certificate coverage, upstream protocol) | NSTL rules |

An object the schema or admission layer rejects is removed before the refs and semantic layers run, because the API
server would never store it. Each rule names the upstream condition reason (or the CRD message, or for GT004 the
field-documentation sentence) it reports; `RULES` in `src/gwsem/model.py` gives the file and line.

## Decisions the specification leaves open, and what `gwsem` chose

- **Route kinds per protocol.** HTTP and HTTPS carry HTTPRoute and GRPCRoute; TLS carries TLSRoute; TCP and UDP carry
  TCPRoute and UDPRoute. The specification says the set is implementation-specific.
- **Supported appProtocols for an HTTPRoute backend.** Unset, `http`, `https`, `kubernetes.io/h2c`,
  `kubernetes.io/ws`, `kubernetes.io/wss`. The appProtocol text is in the experimental-channel description of
  `BackendRef`; an implementation may support more or fewer.
- **Reason precedence on a parentRef.** NoMatchingParent, then NotAllowedByListeners, then
  NoMatchingListenerHostname. On a backendRef: InvalidKind, then RefNotPermitted, then BackendNotFound, then
  UnsupportedProtocol. On a certificateRef: InvalidCertificateRef for a bad kind, then RefNotPermitted, then
  InvalidCertificateRef for a missing or malformed Secret (the specification requires RefNotPermitted to win over
  InvalidCertificateRef only when the reference is not allowed).
- **Malformed Secret.** Type other than `kubernetes.io/tls`, or `tls.crt`/`tls.key` missing, not base64, or not a
  parseable PEM certificate and private key. Certificate chains, expiry and key-pair matching are not checked here.
- **Namespace labels.** Every Namespace gets `kubernetes.io/metadata.name`, as Kubernetes sets it automatically.

## Not implemented

Address assignment, GatewayClass acceptance, listener `UnsupportedProtocol` and `PortUnavailable`, route status for
TLSRoute, TCPRoute and UDPRoute, `UnsupportedValue` for unknown enum values, the experimental channel, BackendTLSPolicy,
filters' runtime effects (header modification, mirroring, URL rewrite), timeouts, session persistence, update-time
(transition) rules, conflicts across Gateways that share addresses, and every behaviour a data plane decides.

## How it was evaluated

On the independent corpus it runs next to NSTL, the API server and egctl. Because it was written after R1 with the
corpus, the upstream reasons and the operators in view, its results on that corpus are a consistency check of the
same kind as NSTL's on the synthetic benchmark. Two comparisons are not circular: per-object agreement of its schema
and admission layers with kube-apiserver v1.31.0, and the held-out upstream examples (`data/independent/heldout/`),
which were frozen in `FREEZE_V2.json` before any checker ran on them.
