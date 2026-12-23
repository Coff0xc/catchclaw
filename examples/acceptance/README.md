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

## Strict release authorization

The quickstart gate runs in demo mode so a reader can verify decisions with a
local test key. Release teams can run a strict gate with inputs approved and
stored independently of the publisher.

1. Compile the candidate plan with its release policy, inventory and actual
   Overlay. Pass that same Overlay to `accept run` and use `--bundle-out` to
   retain the normalized evidence evaluated by the run. A policy rejection
   still writes requested output files and exits with status 2. The normalized
   evidence can contain sensitive report data. Store it within the authorized
   evidence boundary.
2. Sign the candidate profile and retain the previously accepted, signed baseline.
   In strict mode both profiles must use the individually approved policy digest
   and have the configured product ID and subject name. The baseline can have an
   earlier version. The operator pins the candidate plan and baseline profile IDs.
3. Keep the authorization file and trusted public PEM files in an operator-managed
   location separate from the candidate. The authorization uses the following
   fields. Replace the placeholders with independently reviewed values.

~~~json
{
  "schema": "catchclaw.release-authorization/v1",
  "product_id": "example.ai-service",
  "subject_name": "Example AI Service",
  "plan_id": "<approved candidate plan_id>",
  "policy_digest": "<approved policy_digest>",
  "baseline_profile_id": "<accepted profile_id>",
  "grants": [
    {
      "key_id": "<candidate publisher key ID>",
      "principal": "release-automation",
      "role": "candidate_publisher",
      "not_before": "2026-12-01T00:00:00Z",
      "expires_at": "2027-01-01T00:00:00Z"
    },
    {
      "key_id": "<baseline publisher key ID>",
      "principal": "release-owner",
      "role": "baseline_publisher",
      "not_before": "2026-12-01T00:00:00Z",
      "expires_at": "2027-01-01T00:00:00Z"
    }
  ]
}
~~~

4. Pass the independently managed authorization inputs and exact normalized
   candidate bundle to the gate. Repeat `--trust` for each authorized signer.
   Grants are checked at current gate time. Their start is inclusive and their
   expiry is exclusive. Challenges require a `challenge_reviewer` grant whose
   principal matches the challenge actor and whose signature covers a reference
   to a receipt in the candidate or accepted baseline.

~~~sh
catchclaw accept gate candidate.json --strict --authorization authorization.json \
  --plan plan.json --overlay overlay.yaml --baseline accepted.json \
  --bundle normalized-candidate.json --trust publisher.pem --trust baseline.pem \
  --out gate.json --facts-out gate-facts.json
~~~

Use `accept show PROFILE --facts-out NEW_FILE` to export the same language-independent
format for an existing profile. These sidecars link the profile ID, outcome,
blocker codes and available evidence references. The signed profile keeps its
original text and signature.

## Compare two acceptance runs

Use `accept run --semantics-out NEW_FILE` to save a semantic comparison snapshot
alongside the usual profile. The snapshot is written even when evaluation exits
with status 2. Evaluate each input independently and compare the resulting snapshots.

~~~sh
catchclaw accept compare-semantics before.json after.json
~~~

The result lists added, changed and removed claim IDs for review. For example,
comparing the benign configuration with the vulnerable fixture under the same
strict policy lists `external-egress.approval-required` as changed. A blocked
run still has its original exit status. The snapshot is unsigned. Continue to
use the profile and the release gate for release decisions.

The snapshot includes each applicable observation and its integrity result,
including relevant facts without citations. Plan policy, subject configuration,
verifier build, evaluation flags and machine outcomes are also included. The
bundle creation time, reviewer prose and observations outside the claim scope
are omitted. Real observation timestamps and changed approval outcomes can
affect comparison. Changes to subject configuration or policy conservatively
send all current claims for review.

### Replay benchmark

Run from the Go module directory.

~~~sh
go test ./pkg/catchclaw/acceptance -run '^$' -bench '^BenchmarkBuildProfileReplay$' -benchmem
~~~

This local baseline uses synthetic configuration snapshots and a fixed clock.
The sample below is one Windows amd64 run with Go 1.27.3 on an i7-11800H and
`-benchtime=500ms -count=1`. Times and allocations vary by machine.

| Observations | Claims | Profile ms/op | With snapshot ms/op | With snapshot B/op | With snapshot allocs/op |
|---:|---:|---:|---:|---:|---:|
| 100 | 1 | 7.78 | 6.59 | 4,231,919 | 49,573 |
| 100 | 10 | 7.53 | 7.88 | 4,997,387 | 59,786 |
| 100 | 50 | 10.41 | 12.22 | 7,621,655 | 102,691 |
| 1000 | 1 | 52.52 | 55.86 | 42,015,417 | 477,647 |
| 1000 | 10 | 54.52 | 58.71 | 41,307,288 | 488,472 |
| 1000 | 50 | 63.01 | 68.98 | 45,719,581 | 534,304 |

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

To render the outcome of your own accepted or blocked profile, run
`catchclaw accept show PROFILE --facts-out NEW_FILE` and pass that new file to
`catchclaw localize --lang zh-Hans`.

The JSON view carries the original facts and separate display text. The
`en-XA` and `ar-XB` test locales exercise longer text and right-to-left layout.
An unsupported language or missing translation produces an English message
with a fallback reason. Every message key has a declared reason code and
parameter types.

The producers directory contains synthetic contract fixtures for the PyRIT
adversarial benchmark exporter and AI-Infra-Guard Agent Scan report v1. PyRIT
attack outcomes remain inconclusive until a claim-bound scorer interprets them.
AI-Infra-Guard MCP Scan emits SARIF 2.1.0 and uses the shared SARIF adapter.
