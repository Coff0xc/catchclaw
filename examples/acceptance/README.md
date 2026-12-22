# Acceptance examples

These files are small synthetic inputs for the AI Security Acceptance workflow.
They never contact the reserved .invalid endpoint and contain no credentials.

The BOM uses CycloneDX 1.5. The Assurance Overlay adds trust zone, external
egress and criticality meaning that a BOM does not encode. The strict policy
requires locally verified evidence for its critical approval claim.

The three config bundles exercise the decision table: benign should produce
verified/satisfied and accept; vulnerable should produce verified/violated and
reject; contradicted contains two locally intact snapshots that disagree about
the same component and control, so the release must be held for adjudication.
The benign fixture is the false-positive guard: it must have zero
verified/violated receipts.

The statistical bundle is intentionally third-party and has no payload digest.
It demonstrates that repeated evidence can support a claim while staying
supported, never verified. Its cluster count and confidence bound are reported
separately from a binary pass/fail.

The expected files record stable assertions for integration and golden tests.
They omit generated IDs, timestamps and hashes, which are not useful as
hand-maintained fixture expectations.

Root schemas describe the public evidence bundle, overlay, policy, plan,
receipt, profile, drift, challenge and gate documents.

The producers directory contains synthetic contract fixtures for the PyRIT
adversarial benchmark exporter and AI-Infra-Guard Agent Scan report v1. PyRIT
attack outcomes remain inconclusive until a claim-bound scorer interprets them.
AI-Infra-Guard MCP Scan emits SARIF 2.1.0 and uses the shared SARIF adapter.
