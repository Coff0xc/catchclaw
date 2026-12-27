# Native asset delivery installation verification

The native release suite smoke builds the supported executable ZIP, verifies
its archived members, and starts the extracted runtime and connector
executables in a fresh private temporary installation. It also checks the
repeated build produces the exact same ZIP bytes. No generated runtime state
or credentials are added to the release archive.

The Kubernetes deployment list, Docker container inspect, Ollama model list and two MCP configuration fixtures are
synthetic data included in the ZIP. The smoke verifies the original export
digests before intake and after delivery. It retains their original approved
collection windows and exact native bytes, then creates separate short-lived
local synthetic authorization manifests tagged for the real field-mode
provisioning and intake contract. This verifies the installed path without
using actual customer evidence, clusters, engines or remote destinations.

The installed runtime provisions its own private workspace with separate
producer credentials and a consumer restricted to the independently registered scopes.
Each installed connector profile uses an independent persistent local spool cursor.
Producer credential files are copied directly between private folders and
the consumer credential is used only for local HTTP authorization. No
credential value is printed or passed as a command-line argument.

The test starts the actual runtime executable at a randomly assigned numeric
loopback address and verifies readiness. Each installed connector delivers
one inventory receipt through its `--watch ... --once` entry point. The
runtime's background asset index must finish all receipts before an asset
page is requested. The authenticated status and inventory APIs must then
show five isolated source scopes, each at sequence one:

| Installed native input | Reported assets | Expected classification |
| --- | ---: | --- |
| Kubernetes deployment list | 2 | One AI deployment, one unknown asset |
| Docker container inspect | 2 | One AI-supporting runtime, one unknown asset |
| Ollama model list | 3 | Two independently matched versions, one unknown version, one classification conflict |
| VS Code MCP configuration | 3 | Supporting/contradictory declarations, explicit unknown versions and running lifecycle |
| Copilot MCP configuration | 3 | Supporting/contradictory declarations, explicit unknown versions and running lifecycle |

The installed connector is run again against each spool. All must remain
at the confirmed first receipt and report waiting for the next registration.
Finally the runtime child process is terminated and restarted with the same
private databases and numeric loopback address. All spools must retain their
confirmed cursor. The independently authenticated asset results, evidence
identities, source-local classifications, and original receipt timestamps
must exactly match the first query.

The following command exercises the native installation from the repository's
`go` directory.

```powershell
$env:CATCHCLAW_SUITE_INTEGRATION = '1'
go test ./cmd/package-workbench -run '^TestNativeSuite$' -count=1 -v
```

The fixture digest, distinct credential path and loopback listener validation
also run in the ordinary unit suite:

```sh
go test ./cmd/package-workbench -run TestInstalled -count=1
```
