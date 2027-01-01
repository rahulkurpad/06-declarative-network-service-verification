"""A layered checker for a subset of Gateway API v1.2.1 (standard channel): Gateway, HTTPRoute, ReferenceGrant.

The layers are kept apart because they answer different questions and are enforced by different parties:

  schema     the OpenAPI schema of the vendored CRDs (types, required fields, enums, patterns, ranges, list keys)
  admission  the CEL validation rules (`x-kubernetes-validations`) of the same CRDs
  refs       reference resolution: backendRefs, certificateRefs and the ReferenceGrants that permit them
  semantic   cross-resource semantics: listener conflicts, route kinds, route attachment (sectionName, port,
             allowedRoutes namespaces and kinds) and listener/route host-name intersection

Runtime behaviour (routing precedence, redirect targets, certificate coverage) is left to the NSTL verifier, which
reads the translated document. An object that fails the schema or admission layer is removed before the later
layers run, because the API server would not store it.

Each rule reports the upstream condition reason or CRD message it implements, so a finding is scored by reason, not
through a hand-written rule map. This module does not import `nstl` or `gwbench`; it re-implements the small pieces
of Gateway API semantics it needs from the specification text. It does not implement the whole specification: see
`RULES` for what is covered and `docs/gateway_semantics.md` for what is not.
"""
from .check import LAYERS, check  # noqa: F401
from .model import RULES, Finding  # noqa: F401
