# NSTL language reference (version 1.0)

A core document has these top-level fields (see `schema/nstl.schema.json` for types and enumerations):
`nstl`, `reference_day`, `services`, `load_balancers`, `certificates`, `policies`, `default_policy`.

## Template layer

- `params`: a map of defaults. `expand(doc, overrides)` rejects overrides of undeclared parameters.
- `"${name}"` as a whole string keeps the parameter's type. Inside a longer string it is replaced by its text.
- A list element `{"$repeat": {"count": N, "var": "i", "start": 0}, "$body": {...}}` becomes N copies of the body.

## Reference semantics (`src/nstl/semantics.py`)

- Lower priority number wins for routes and policies.
- Path prefixes match on segment boundaries. `/a` covers `/a` and `/a/b`, not `/ab`.
- A host pattern `*.x` matches exactly one label in front of `.x`.
- Route A covers route B when host, path prefix and methods of A include those of B. An absent field means any.
- Policy decision: applicable rule with the smallest priority number; on a tie, deny wins; otherwise `default_policy`.
- Weights are used only by the `weighted` algorithm.
- Upstream protocol must equal the member listener protocol. A `tcp` health check works against any listener.
- A dependency must point to the same or a deeper tier (edge, app, data) and the dependency graph must be acyclic.
- Listeners of one load balancer may share a port when they are distinct: same protocol and no host name in common.
  LB007 reports a shared port with different protocols or a shared host name. This follows the Gateway API v1.2.1
  definition of distinct listeners.
- A redirect target may carry `"external": true`, meaning the target is outside the document. RT005 and RT007 do not
  follow external redirects. The generator never writes the field; the Gateway API translator sets it when no listener
  of the same Gateway has the target's scheme and port and serves its host.

## Rules

`src/nstl/verifier.py` holds the rule table (`RULES`). There are 38 rules. LB007, LB008 and RT008 are extension rules for the gap analysis, and `verify(doc, extended=False)` runs the
35 core rules. A test checks that each rule has a trigger and that the paper's rule table mentions every identifier.
