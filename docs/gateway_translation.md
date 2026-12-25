# Independent corpus: Gateway API v1.2.1 to NSTL

This note describes the independent evaluation in `data/independent/`, the translator in `src/gwbench/translate.py`
and the scoring in `scripts/score_independent.py`. The rules below were fixed before the evaluation ran
(`data/independent/FREEZE.json`); the scoring decisions taken afterwards are in `data/independent/DEVIATIONS.md`.

## Sources and authorship

| Part | Source | Fault author | License |
| --- | --- | --- | --- |
| Base objects (4 Gateways, 12 Services) | `conformance/base/manifests.yaml`, Gateway API v1.2.1 | none | Apache-2.0 |
| 36 positive cases | `conformance/tests/{httproute,gateway}-*.yaml` whose test asserts acceptance | none | Apache-2.0 |
| 16 negative cases, 21 invalid objects | the same directory; label and reason from the Go test that asserts the failure | Gateway API project | Apache-2.0 |
| TLS Secrets | rebuilt at evaluation time as `conformance/utils/suite/suite.go:356-363` does | none | generated |
| 788 fault mutants, 135 benign mutants | `src/gwbench/mutate.py` applied to the 36 positive cases | this study, from upstream reasons and CRD messages | Apache-2.0 / CC BY 4.0 |

The vendored files and their SHA-256 are in `data/independent/upstream/gateway-api-v1.2.1/` and its
`UPSTREAM_SHA256SUMS`; `scripts/fetch_gateway_api.py` re-creates them from the release tarball, whose digest is pinned.
Five tests are excluded because they test the data plane or change objects during the test (`corpus.py`, `EXCLUDED`).

Each fault operator names one upstream statement of invalidity: a route or listener condition reason in
`apis/v1/shared_types.go` or `apis/v1/gateway_types.go`, the `Listener.TLS` field documentation, or a CEL or OpenAPI
constraint in the standard CRDs. The operator list was enumerated from those files, not from the NSTL rules, and
`gwbench` does not import `nstl` (`tests/test_independent.py` checks this). Operators were written by the same person who
wrote NSTL, so the mutants are independent of the rules in where the fault classes come from, not in who typed them.
The upstream negative cases are the part whose faults and labels were written by someone else.

## Translation rules

- Namespaces are flattened. Services, Gateways, routes, pools and certificates get counter names (`svc-001`, `gw-001`,
  `rt-001`, `pool-001`, `cert-001`), and a provenance table maps each back to its source object.
- A Service becomes an NSTL service in tier `app` with one listener per port. `appProtocol` unset, `http`,
  `kubernetes.io/h2c` or `kubernetes.io/ws` gives `http`; `https` or `kubernetes.io/wss` gives `https`; anything else
  gives `tcp`.
- A TLS Secret becomes a certificate when `tls.crt` parses as X.509 with at least one DNS name. Subjects are the DNS
  names, `not_after` the expiry day and the key its type and size. A Secret that does not parse contributes nothing.
- A Gateway becomes a load balancer. HTTP and HTTPS listeners are kept; TLS, TCP and UDP listeners are dropped and logged.
  An HTTPS listener's first certificateRef resolves to the certificate of a core-group Secret, or else to a name that
  does not exist. The minimum TLS version is written as 1.2 because the standard channel has no such field.
- An HTTPRoute parentRef selects the listeners of the named Gateway that match its `sectionName` and `port`. Among
  those, the route attaches where its host names intersect the listener host name under the Gateway API rule (a
  wildcard matches one or more labels). If none intersects, it attaches to all selected listeners with its host names
  copied literally (`hostname-no-intersection-fallback`). If no listener is selected, the route is dropped and the
  translator records `no-matching-parent`.
- Each match becomes one NSTL route per effective host name. `PathPrefix` is kept (trailing `/` removed). `Exact`,
  `RegularExpression`, header and query matches are dropped and logged. Priorities follow the HTTPRoute precedence order
  (host name characters, prefix length, method, then `{namespace}/{name}` and rule order).
- A `RequestRedirect` filter becomes a redirect; an unset path becomes `/`, an unset host the route host when it is
  specific. Each backendRef becomes a pool with one member; a backendRef to a missing Service or to a non-Service kind
  names a member service that does not exist. Weights are copied.
- A listener with no attached route gets a deny-404 route, the Gateway API answer when nothing matches; findings on
  it are dropped. A listener without a host name gets its routes' host names, or `any.invalid` when there are none;
  TL002 findings on `any.invalid` are dropped.
- Policies are empty and the default is `allow`, since Gateway API has no access policy.

## Scoring

- Unit: one labelled object (Gateway or HTTPRoute) in one case.
- On a mutant, a checker gets credit only for what is new compared with the clean parent case.
- `matched` for NSTL means a new finding from a rule listed for the label's reason in `reason_rule_map.csv`.
- Masked rules (`rule_mask.csv`) are never counted: HC001 to HC005, RT004, TL001.
- A detection is *translator-dependent* when a translator event that decided what NSTL sees touched the object
  (`DEPENDENT_EVENTS` in `translate.py`).
- `admission` is a server-side dry run against kube-apiserver v1.31.0 with the v1.2.1 standard CRDs, so it applies
  OpenAPI and CEL validation and nothing else. `egctl` is `egctl x translate` from Envoy Gateway v1.2.1, an
  open-source implementation, scored on `Accepted=False`, `ResolvedRefs=False` and listener `Conflicted=True`.

pyang and yanglint were not run: the corpus contains no YANG modules or YANG instance data, and a YANG model of these
objects would have had to be written for the purpose, which would put the comparison back in one author's hands.
