# Run the local risk workbench

[简体中文](README.zh-Hans.md)

The workspace uses the actual JSON outputs of the refund, public ingress and supplier CLI workflows. Its manifest explicitly lists the original reports to load. Case grouping uses the tenant, region, environment, connector and applicable deployment binding, supplier origin and advisory. Events use the effective cutoff first and availability cutoff second. Reports with different decisions at both matching cutoffs stay visibly conflicted.

## Start a session

Run `catchclaw risk workbench` with the local binary, or start from the repository root with Go installed.

```sh
cd go
go run . risk workbench
```

Open the printed URL. Choose **Load sample** and **Open support-mcp**. Follow the original risk, repair and recurrence. Ten embedded CLI outputs yield 14 cases, five with reviews and two reopened.

Choose **Import Go reports** to select one or more synthetic JSON outputs from `risk behavior`, `perimeter`, `supply`, `perimeter-verify` or `supply-verify`. Skip the manifest and source exports. Try importing `ingress-discovery.json`, then adding `ingress-mcp-repair.json` and `ingress-recurrence.json`. The list refreshes automatically.

Go checks the report schema, scope, identity, time order and review consistency. These checks cannot authenticate the sources. A failed batch leaves all cases unchanged. Duplicate content retains the first original. The single-operator process keeps up to 32 reports in memory, 8 MiB each and 32 MiB in total. Refreshing the browser preserves the session. Stopping the process clears it. Use synthetic data only.

## Reproduce the reports and open a read-only view

From the repository root, use Bash or Git Bash for Windows.

```sh
out=$(mktemp -d)
(cd go && go build -o "$out/catchclaw" .)
bash examples/enterprise/workbench/replay.sh "$out/catchclaw" "$out"
"$out/catchclaw" risk workbench --reports "$out"
```

Open the `http://127.0.0.1:…/` address printed by the command. On Windows, build and run `catchclaw.exe`. Stop the server with Ctrl+C. `--port` optionally selects a loopback port, while `--check` prints the normalized case data for independent replay.

The **risk list** can search cases and filter by type or decision. **Case details** show scope, owner, the timeline, observed facts and source references, with links to the original reports. **Repair reviews** show a change record, the before and after conclusions, business checks and follow-up decisions. Selecting an earlier report preserves the latest case status at the top.

With `--reports`, the workbench only reads the files listed in the manifest at startup and disables browser writes. A customer pilot requires a separately authorized integration. [Product overview](../../../README.md) · [Offline introductory viewer](demo.html)
