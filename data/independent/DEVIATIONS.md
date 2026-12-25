# Deviations after the freeze

The corpus, labels, reason-to-rule map, rule mask, translator and mutation operators were frozen at
`2026-12-24T20:14:52Z` (`FREEZE.json`). Before the freeze the translator was run over every case only to check that it
did not raise; the NSTL verifier was not run on any translated case before the freeze. The first evaluation started at
`2026-12-24T20:18Z`. None of the frozen files changed afterwards, and `scripts/build_independent_corpus.py --check`
confirms that. Three decisions about scoring were made after the first evaluation, and they are listed here because they
were not fixed in advance.

1. **egctl reads no Secret or ReferenceGrant from its input file.** The first run showed every HTTPS listener with
   `InvalidCertificateRef: Secret ... does not exist`, including listeners whose Secret was in the input. Reading the
   Envoy Gateway v1.2.1 source (file `load.go` of package `gatewayapi/resource`, the `switch gvk.Kind` at lines 99 to 301) shows
   that the offline loader handles GatewayClass, Gateway, the route kinds, Namespace, Service and Envoy Gateway policy
   kinds, and no Secret or ReferenceGrant. `scripts/score_independent.py` therefore drops egctl flags with reason
   `InvalidCertificateRef` or `RefNotPermitted` and treats labels with reasons
   `ListenerReasonInvalidCertificateRef`, `ListenerReasonRefNotPermitted` and `RouteReasonRefNotPermitted` as not
   evaluable for egctl. Other consequences of the missing Secrets (for example `NoReadyListeners` on a route whose only
   listener is HTTPS) are kept and reported as egctl false alarms.
2. **egctl rejects a whole input file when any object fails its local CRD validation.** In those 374 cases the object
   named in the error counts as flagged by egctl and the other objects of the case are not evaluable for egctl.
3. **41 benign labels point at an object that is not in the case.** `BN-RENAME-ROUTE` renames an HTTPRoute, and the
   corpus builder copied the parent's labels unchanged, so the label still names the old route. Such a label can never
   be flagged and would have counted as a clean result for every checker. The scorer skips every label whose object is
   not in its case, which removes exactly these 41. The corpus files were not changed, so the freeze still holds; the
   fix belongs in `src/gwbench/corpus.py` at the next freeze.
4. **A finer translator-dependence count.** The frozen marker (`DEPENDENT_EVENTS`) flags a detection whenever any
   such event touched the object. `listener-any-host` touches almost every conformance Gateway, because most have no
   listener host name, and it can only change RT008 and TL002. The scorer therefore also reports `dependent_relevant`,
   which ignores `listener-any-host` unless the detection includes RT008 or TL002. Both counts are published; the
   frozen one is the upper bound.
5. **One more label is not evaluable for egctl.** `unresolved-gateway-with-one-attached-unresolved-route` is labelled
   "ResolvedRefs False, any reason" upstream, and its fault is a certificateRef to a Secret that does not exist. Since
   egctl cannot load Secrets (item 1), the label is treated as not evaluable for egctl, like the other certificate
   labels.
