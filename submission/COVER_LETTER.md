Dear Editor,

I submit "A Mutation Benchmark and Gap Analysis for a Static Verifier of Declarative Network-Service Configuration" for
consideration as a regular paper.

The paper defines NSTL, a small declarative language for load balancing, routing, TLS, health checks, service
dependencies and access policy, and a static verifier with 38 rules. Its main contribution is the evaluation design: a
seeded mutation benchmark with 32 fault operators, 5 benign operators and 5 gap operators on 50 synthetic documents. Each
operator is mapped to a fault kind from published studies of configuration and firewall-policy errors. The paper states
that the verifier's 100% detection of its own fault operators holds by construction and is not a recall estimate. It
reports what other classes of checker detect, with bootstrap intervals over bases and over operators, and separates the
gaps a new rule can close from gaps that need stated intent. Independent references (OpenSSL host-name verification,
NetworkX, enumeration of concrete requests) check the shared semantics and four rules. They exposed one case-sensitivity
defect, which is fixed and described.

To address the circularity of that benchmark, the paper adds an independent evaluation on the public Gateway API
v1.2.1 conformance manifests: 21 faults written and labelled by the Gateway API project and 788 mutants whose fault
classes come from the upstream condition reasons and CRD validation rules. The corpus was frozen before evaluation,
and the verifier is compared there with Kubernetes API server admission and the open-source Envoy Gateway
implementation. In that frozen run the verifier finds 9 of the 21 upstream faults, is blind to faults that need
namespaces, reference grants or route kinds, and raises 11 false alarms where its semantics are stricter than Gateway
API's. A revision, under a second freeze, follows the specification text for listener distinctness, wildcards,
redirects, route attachment and reference grants: it removes the 11 false alarms and finds 14 of the 21. A layered
checker for a subset of Gateway API, with schema, admission, reference and cross-resource layers, finds the rest, but
it was written with the corpus in view and the paper says so; its schema and admission layers agree with the API
server, including on held-out upstream examples. The paper makes no claim of Gateway API compliance.

The limits are stated in the paper. The operators that apply the upstream fault classes and the translator to NSTL are
the author's, nginx, HAProxy, Envoy and the Istio analyzer were not run, and no production configuration was used. Code, data, raw results and a reproduction script will be released in a public repository with a tagged version; the
public copy is not yet published.

The manuscript is original, is not under review elsewhere, and has no earlier publication. I used an AI coding assistant
as described in the disclosure statement in the manuscript and in `DECLARATIONS.md`. I have no conflict of interest to
report.

Sincerely,
Rahul Kurpad
Independent researcher
rahul.kurpad@gmail.com
ORCID 0009-0007-1478-9881
