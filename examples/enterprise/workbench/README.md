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

## Recalculate a repair from a case

1. Open **support-mcp** and choose **Verify the repair**. At 12:21 UTC the Go verifier checks the effective gateway revision, independent observation and both authorization outcomes. That review recommends closure. The header retains the later reopened state.
2. Choose **Verify with follow-up** to include the 12:31 UTC rollback and see the case reopen. Try the supplier rollback on **mcp-live**. Repair evidence is also available for **agent-admin**, **model-live** and **plugin-live**.
3. Open **Verification runs** to inspect each result, input digest and original report. Identical reports are stored once. Every completed calculation gets a run record, up to 256 per case per session. Refund activity is view-only.

Use **Download sample evidence** as a template. **Verify my evidence** accepts one synthetic `catchclaw.workbench-review-input/v1` JSON file up to 8 MiB with a scoped `policy`, 1–32 raw `exports`, one `change`, `before_at`, `at`, optional `follow_at` and `max_age_ms`. Use RFC 3339 timestamps. Each timestamp is both the effective and knowledge cutoff. The policy's output directory is unused.

Remove the export with `source_id` equal to `business` from the downloaded file and try again. The verifier requests evidence. Contradictory reports at identical cutoffs stay visible. A mismatched scope or binding is rejected. The workbench performs local checks only and cannot change deployments or close external tickets.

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

To rebuild the embedded source material with Bash and jq, run `bash examples/enterprise/workbench/pack-material.sh "$out"`. Offline CI compares both source bundles, all ten reports and the manifest with the embedded copies.
