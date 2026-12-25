# Limitations

1. **Verifier rate holds by construction.** The verifier detected and attributed every distinct single-fault mutant
   because each operator was written together with the rule it targets. This checks that rules and operators agree. It
   is not an estimate of recall on real faults.
2. **Gap operators.** Five operators inject faults the first rule set did not cover. Three (listener port clash, route
   host not served by its listener, unreferenced pool) needed only a structural rule, and rules LB007, LB008 and RT008
   now cover them, again by construction. Two (allow-everything rule, swap to another valid pool) need the author's
   stated intent and stay undetected, apart from 5 incidental LB008 findings on the swap.
3. **Shared semantics.** The simulated probe and the verifier call the same functions in `src/nstl/semantics.py`. The
   probe is not a traffic test and not an independent oracle.
4. **Duplicates.** Different seeds can yield the same document. Counts use distinct documents by hash (2705 of 3156
   single-fault mutants).
5. **Intervals have narrow meaning.** Baseline rates carry cluster-bootstrap intervals over bases and over operators.
   The operator interval treats the author's operators as a sample, which they are not. No intervals are given for the
   verifier, and no p-values are reported.
6. **Synthetic corpus.** Generated documents are tidy. Real configurations carry history and exceptions that may cause
   false alarms or different detection rates.
7. **Labels by construction.** Of 600 two-fault mutants, 4 are not attributed twice. Two have a second operator that
   removes the member the first fault concerned, one has a second operator that produces no fault, and one is a real
   blind spot (HC002 sees nothing in an empty pool). See `results/summary/pair_misses.csv`.
8. **Rules without a fault operator.** HC004, LB006 and RT007 are covered by unit tests only.
9. **Baselines are my implementations.** nginx, HAProxy, Envoy and the Istio analyzer were not run, and no result is
   claimed for them. On the synthetic benchmark the only off-the-shelf references are OpenSSL host-name verification
   and NetworkX, as oracles for pieces of the semantics. On the Gateway API corpus, Kubernetes API server admission
   (v1.31.0) and Envoy Gateway `egctl` (v1.2.1) were run. pyang and yanglint were not run, because no input is YANG.
10. **Semantics are a model.** Draining, retries, stateful health checking, certificate chains and revocation are not
    modelled.
11. **Route density.** Time is linear in services only at a bounded number of routes per listener. Pairwise route checks
    and the probe are about quadratic in routes per listener.
12. **Timings.** Measured on one machine with a pure-Python implementation. Slopes are more reliable than absolute times.
13. **No real-world validation.** No production data were used or are claimed. The Gateway API conformance manifests
    are public test fixtures, not deployed configurations.
14. **Single author, single fault model.** On the synthetic benchmark, operators, expected rule identifiers and baselines
    are one author's. The Gateway API corpus adds 21 faults written and labelled by the Gateway API project and 788
    mutants whose fault classes come from the upstream specification, but its operators, translator and
    reason-to-rule map are still this author's. The
    taxonomy anchors in `data/operator_taxonomy.csv` show that each fault kind is recognised in the literature. They do
    not give frequencies, and 4 of 37 operators have no anchor.
15. **Independent oracles cover part of the semantics.** Matching, policy decisions, host names, DP001, RT001, DP004 and
    PL004 are checked. Health-check compatibility, redirects, TLS version policy and expiry are not.
16. **Translation decides what NSTL sees.** On the Gateway API corpus the translator drops exact, regular-expression,
    header and query matches, TLS, TCP and UDP listeners, namespaces and reference grants, and fills NSTL fields Gateway
    API lacks. Health-check rules, RT004 and TL001 are masked. Detections that rest on a translator decision are counted
    separately (`dependent_relevant` in `results/independent/scores.csv`).
17. **Few upstream faults.** Only 21 objects carry an upstream failure label, so per-reason results on them are
    anecdotes. The 788 mutants give rates, but they are clustered in 36 parent cases.
18. **egctl is one implementation and is handicapped offline.** Its v1.2.1 file loader reads no Secret or ReferenceGrant,
    so its certificate and reference-grant results are excluded, and it rejects a whole input when one object fails its
    local CRD validation. Five scoring decisions were taken after the first run; they are listed in
    `data/independent/DEVIATIONS.md`.
19. **Semantics that disagree with Gateway API.** LB007 (one port, one listener), RT007 (redirect needs a listener of the
    target scheme on the same balancer) and the one-label wildcard behind RT008 are stricter than Gateway API and caused
    all 11 verifier false alarms on valid upstream objects.
