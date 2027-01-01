# Gaps that only a person can close

1. **Independent mutant authors.** All 37 synthetic fault and gap operators, their expected rule identifiers and the
   baselines were written by the author. The Gateway API corpus (paper Section VII) supplies 21 upstream-authored faults
   and 788 mutants whose fault classes come from the specification, but its operators, translator and reason-to-rule
   map are still the author's. Ask two or three practitioners who have not seen the verifier to write NSTL faults or
   review the translator rules in `docs/gateway_translation.md`, then rerun. This remains the largest weakness.
   The revised run (R2) and the layered checker in `src/gwsem` were written after the first run, on the same corpus,
   so a fresh set of independently labelled status-level faults (route attachment, reference grants, certificate
   references) is needed to test the reference and cross-resource layers blind; the held-out examples test only
   admission.
2. **Product validators.** nginx, HAProxy, Envoy and the Istio analyzer were not run. Kubernetes API server admission
   (v1.31.0) and Envoy Gateway `egctl x translate` (v1.2.1) were run on the Gateway API corpus. `egctl` cannot load
   Secrets or ReferenceGrants offline, so a run of a full Gateway API implementation in a cluster would give a cleaner
   comparison; a person must decide whether that is worth doing and on which implementation.
3. **Real configurations.** The paper uses no production data. Anonymised real configurations, with permission, would
   test the false-alarm rate and whether generated faults resemble real ones.
4. **Fault frequencies.** The taxonomy anchors show recognised kinds, not rates. A study of real incident data is needed
   for weighting. Four operators (DP-TIER-INVERSION, RT-REDIRECT-LOOP, GP-ORPHAN-POOL, GP-WRONG-BACKEND) have no
   published anchor.
5. **Venue checks.** Confirm the article processing charge and any waiver for IEEE Access, and the call, page limit and
   deadline for IEEE NetSoft. These were not verifiable here.
6. **Final read and signature.** The author must read the manuscript end to end, confirm every claim in their own words,
   and accept the AI-use statement before submitting. Submission forms (copyright or open-access agreement, author
   verification) are completed by the author.
7. **Prior-review input.** The review result file named in the task was not available, so the checklist was rebuilt from
   the task text and checked against the study. Compare it with the original review if that file can be recovered.
