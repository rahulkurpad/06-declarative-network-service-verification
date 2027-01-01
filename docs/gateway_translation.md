# Independent corpus: Gateway API v1.2.1 to NSTL

This note describes the independent evaluation in `data/independent/`, the translator in `src/gwbench/translate.py`
and the scoring in `scripts/score_independent.py`. There are two runs. R1, in `results/independent/v1/`, used the
rules under "Translation rules" below, fixed before it ran (`data/independent/FREEZE.json`); the scoring decisions
taken after it are in `data/independent/DEVIATIONS.md`. R2, in `results/independent/v2/`, used the revised translator,
verifier and the layered checker of `docs/gateway_semantics.md`, frozen in `FREEZE_V2.json`; its changes are under
"Revision 2" at the end of this note.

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

## Revision 2

R1 produced 11 NSTL false alarms on valid upstream objects and left 12 of the 21 upstream faults unflagged. Revision 2
changes the translator and two verifier rules where the Gateway API v1.2.1 text says R1 was wrong, and adds the
layered checker of `docs/gateway_semantics.md`. The corpus, labels, operators and the v1 tables did not change.

| R1 cause | Specification text | Revision 2 change |
| --- | --- | --- |
| LB007 on listeners that share a port with distinct host names (5 false alarms) | listeners on one port are distinct when they share a protocol and have unique host names (`gateway_types.go`:72-157) | LB007 fires only on a protocol clash or a shared host name |
| RT007 on redirects to a scheme the Gateway does not serve (4) | a redirect only writes a `Location`; its port is the scheme's well-known port or the listener port (`httproute_types.go`:1164-1188) | the translator resolves (scheme, port, host) against the Gateway's listeners and marks unresolved targets `external`; RT005 and RT007 skip them |
| RT008 on route hosts with two labels under a listener wildcard (2) | a listener wildcard matches any number of labels (`gateway_types.go`:135, :272) | the listener's NSTL host names include the multi-label hosts it serves; a host a more specific listener on the same port claims is dropped (listener isolation, :174-179) |
| route attached despite allowedRoutes (2 misses) | `NotAllowedByListeners` (`shared_types.go`:326) | a route is placed only on listeners whose namespaces and kinds admit it (event `not-allowed-by-listeners`, counted as a translator detection) |
| listener naming a route kind it cannot carry (2 misses) | `InvalidRouteKinds` (`gateway_types.go`:550, :1134) | none in the translator, since NSTL has no route kinds; the layered checker reports it (GT001) |
| parentRef sectionName or port matching no listener (3 misses) | `NoMatchingParent` (`shared_types.go`:336) | unchanged: the translator already noticed it; the layered checker reports it (GT010) |
| cross-namespace reference resolved without a ReferenceGrant (5 misses) | `RefNotPermitted` (`shared_types.go`:380, `gateway_types.go`:1140) | the reference stays unresolved (events `backend-ref-not-permitted`, `cert-ref-not-permitted`), so NSTL reports LB002 or TL004; both events are translator-dependent |

`reason_rule_map_v2.csv` differs from `reason_rule_map.csv` in two rows: RouteReasonRefNotPermitted maps to LB002 and
ListenerReasonRefNotPermitted to TL004. The layered checker is scored by reason (`scripts/score_independent.py`), with
`gwsem_label_map.csv` for the four OpenAPI labels.
