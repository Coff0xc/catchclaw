# Discover third-party model, MCP and plugin supply-chain risk

[简体中文](README.zh-Hans.md) · [Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28)

The operator policy scopes three synthetic exports to one enterprise tenant, region and connector. The inventory lists the deployment, dependency slot, binding and owner. The runtime reports the effective deployment revision and resolved release. The advisory lists exact releases for one component, with `affected`, `fixed` or `unaffected` statements. Matching uses component kind, publisher, product and distribution origin, together with the exact deployment binding. The coverage and outcome include references that support independent replay.

Build and run from the repository root using Bash.

```sh
out=$(mktemp -d)
(cd go && go build -o "$out/catchclaw" .)
bash examples/enterprise/supply/replay.sh "$out/catchclaw" "$out"
cat "$out/supply-discovery.json"
```

The sample covers four affected deployments across a model, a shared MCP service and a plugin. One MCP deployment has an unresolved release. A plugin outside the listed versions and a same-name plugin from another origin both need evidence. A second deployment reports the exact vendor-fixed plugin release.

The first contract expects exact, resolved vendor release labels. Leave `resolved_version` empty when only a floating alias is available. A release omitted from the notice remains pending. Vendor feeds must be normalized to statements about exact releases for this contract. Exports use registered source authorities, complete snapshots, an effective cutoff (`--at`) and an availability cutoff (`--known-at`, defaults to `--at`). The evidence age limit defaults to 24 hours and can be changed with `--max-age`.

## Review upgrades and recurrence

The replay also emits three per-deployment repair reports and a recurrence report. `risk supply-verify` reconstructs the affected baseline for the specified deployment, dependency and advisory. It checks an independent runtime snapshot collected after the change, an exact vendor `fixed` statement for the change's release, and a specified independent business check on the same effective release and revision.

The second deployment of the shared MCP service stays affected because its version didn't change. The recurrence fixture later returns the repaired MCP deployment to the affected version. Its report reopens the same case and retains the earlier baseline and readback. The independent CI workflow recomputes all five reports on separate runners with isolated networking and compares the files byte for byte.
