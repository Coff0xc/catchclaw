# Acceptance examples

These files are small synthetic inputs for the AI Security Acceptance workflow.
They never contact the reserved .invalid endpoint and contain no credentials.

The BOM uses CycloneDX 1.5. The Assurance Overlay adds trust zone, external
egress and criticality meaning that a BOM does not encode. The strict policy
requires locally verified evidence for its critical approval claim.

The CLI imports each bundle as an external report. The first three cases use the
strict policy. The statistical case uses a policy that accepts conditional
receipts. Follow the commands in the [project README](../../README.md) to
generate, sign, verify and gate the statistical profile.

| CLI report | Evidence | Security | Release decision | Run exit code |
|---|---|---|---|---:|
| benign | supported | satisfied | insufficient evidence | 2 |
| vulnerable | supported | violated | reject | 2 |
| contradicted | conflicted | violated | hold | 2 |
| statistical | supported | satisfied | accept | 0 |

The statistical bundle contains clustered trials from a synthetic third-party
producer. The report includes the number of clusters and the confidence bound.

The strict configuration claim checks whether approval is enabled in the
snapshot. Runtime approval and the order of approval and execution require
separate evidence. To exercise the strict path, run the local configuration test
from the repository root. It reads raw synthetic configuration from a temporary
workspace and evaluates both enabled and disabled settings through the Go
acceptance engine. It signs and verifies each profile before gating.

~~~sh
cd go
go test ./pkg/catchclaw/acceptance -run '^TestLocalApprovalConfigurationStrictGate$' -count=1
~~~

The expected files record stable assertions for the evaluator's direct-load golden tests.
They omit generated IDs, timestamps and hashes, which are not useful as
hand-maintained fixture expectations.

Root schemas describe the public evidence bundle, overlay, policy, plan,
receipt, profile, drift, challenge and gate documents.

The inventory examples include CycloneDX 1.5 and [SPDX 2.3](bom.spdx.json).
The inventory reader projects package identity, supplier, version, package URL
and checksum fields into the plan. It reports unrecognized versions with the
supported inventory versions.

The synthetic [decision facts](decision-facts.json) file has English and
Simplified Chinese views. Run these commands from the repository root.

~~~sh
catchclaw localize --lang en --json examples/acceptance/decision-facts.json
catchclaw localize --lang zh-Hans --json examples/acceptance/decision-facts.json
~~~

The JSON view carries the original facts and separate display text. The
`en-XA` and `ar-XB` test locales exercise longer text and right-to-left layout.
An unsupported language or missing translation produces an English message
with a fallback reason. Every message key has a declared reason code and
parameter types.

The producers directory contains synthetic contract fixtures for the PyRIT
adversarial benchmark exporter and AI-Infra-Guard Agent Scan report v1. PyRIT
attack outcomes remain inconclusive until a claim-bound scorer interprets them.
AI-Infra-Guard MCP Scan emits SARIF 2.1.0 and uses the shared SARIF adapter.
