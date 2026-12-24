# Run the local risk workbench

[简体中文](README.zh-Hans.md)

The workspace uses the actual JSON outputs of the refund, public ingress and supplier CLI workflows. Its manifest explicitly lists the original reports to load. Case grouping uses the tenant, region, environment, connector and applicable deployment binding, supplier origin and advisory. Events use the effective cutoff first and availability cutoff second. Reports with different decisions at both matching cutoffs stay visibly conflicted.

## Reproduce the reports

From the repository root, use Bash or Git Bash for Windows.

```sh
out=$(mktemp -d)
(cd go && go build -o "$out/catchclaw" .)
bash examples/enterprise/workbench/replay.sh "$out/catchclaw" "$out"
"$out/catchclaw" risk workbench --reports "$out"
```

Open the `http://127.0.0.1:…/` address printed by the command. On Windows, build and run `catchclaw.exe`. Stop the server with Ctrl+C. `--port` optionally selects a loopback port, while `--check` prints the normalized case data for independent replay.

The **risk list** can search cases and filter by type or decision. **Case details** show scope, owner, the timeline, observed facts and source references, with links to the original reports. **Repair reviews** show a change record, the before and after conclusions, business checks and follow-up decisions. Selecting an earlier report preserves the latest case status at the top.

The manifest and reports stay in the output directory. The browser reads the local reports loaded at startup, and a restart loads updated reports. Reviews display the Go kernel's decisions and evidence. The local synthetic workspace supports one operator and reads files listed in the manifest. A customer pilot requires a separately authorized integration. [Product overview](../../../README.md) · [Offline introductory viewer](demo.html)
