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
