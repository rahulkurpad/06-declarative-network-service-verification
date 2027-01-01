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

# Revision 2 (R2)

R2 is not a deviation from the frozen R1 protocol; it is a second evaluation, made after R1's results were known, of
a revised translator and verifier and of a new layered checker (`src/gwsem/`). R1's raw results, scores and summary
are kept unchanged in `results/independent/v1/` (rescoring them with the current scorer reproduces `scores.csv` byte
for byte, which a test checks). The R1 translator is the one in commit `a5dbea8`; its SHA-256 is the one in
`FREEZE.json`, which another test checks.

6. **What changed.** `src/gwbench/translate.py`, `src/nstl/verifier.py` (LB007 and RT005/RT007), the NSTL schema
   (optional `external` on a redirect target), the new `src/gwsem/`, `reason_rule_map_v2.csv` (two rows, see
   `docs/gateway_translation.md`) and `gwsem_label_map.csv`. The corpus, the labels, the operators, `rule_mask.csv`,
   `corpus.py`, `gwapi.py`, `fixtures.py` and the vendored upstream files did not change and still match
   `FREEZE.json`.
7. **The R2 code was developed on this corpus.** Every R2 change was made after reading R1's false alarms and misses,
   and the layered checker was run on the corpus while it was written. Its results on the conformance cases and the
   mutants therefore show that it implements the reasons it was written for, in the same sense as NSTL's 100% on the
   synthetic benchmark. They are not a blind estimate.
8. **Second freeze.** `FREEZE_V2.json` records the R2 files and was written before the R2 run, so the reported R2
   results come from exactly those files.
9. **Held-out set.** `data/independent/heldout/` holds the standard examples and invalid examples of the same release
   (Apache-2.0), labelled only by `hack/test-crds-validation.sh` (examples must be admitted, invalid examples rejected).
   They were vendored and labelled, and their file list and digests frozen in `FREEZE_V2.json`, before any checker ran
   on them; their contents were not read beforehand. They test the schema and admission layers only, because their
   labels say nothing about status conditions.
10. **The BN-RENAME label defect (item 3) is not fixed.** Fixing it in `corpus.py` would change `labels.csv`, and R1
    and R2 would no longer score the same labels. Both runs skip the same 41 labels.
11. **Synthetic benchmark under the revised verifier.** The LB007 and RT005/RT007 changes also apply to the synthetic
    benchmark, so it was rerun with the R2 verifier. Every row of `results/raw/detections.csv` (ignoring the
    machine-dependent `runtime_us`), `mutants.csv` and `pairs.csv` matched the committed files exactly
    (`results/raw/rerun_check_r2.json` holds the row digests). The committed files, whose timings were measured on an idle
    machine, were kept; the rerun's timings were taken under a load average above 300 and were discarded.
