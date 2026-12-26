# Run the local risk workbench

[简体中文](README.zh-Hans.md)

The workspace uses the actual JSON outputs of the refund, public ingress and supplier CLI workflows. Its manifest explicitly lists the original reports to load. Case grouping uses the tenant, region, environment, connector and applicable deployment binding, supplier origin and advisory. Events use the effective cutoff first and availability cutoff second. Reports with different decisions at both matching cutoffs stay visibly conflicted.

## Start a session

**Use synthetic data only.** [Verify the archive for your platform](../../../docs/enterprise/workbench-packages.md), extract the whole folder and start **Start-CatchClaw**. The unsigned CI package opens a browser on the local machine.

If you already have the full CLI, run `catchclaw risk workbench`. To run the standalone workbench from the repository root with Go installed, use the commands below.

```sh
go -C go run ./cmd/catchclaw-workbench --open
```

On an empty **Overview**, select **Guided shift → Start exercise → Run check**. Open the finding for `support-mcp` and return to the exercise. Choose **Verify repair** and **Run follow-up** to see a successful review followed by a rollback. Continue to claim the extra entry, then review the three deployments in `DEMO-MCP-01`. The [seven-step guide](../../../docs/enterprise/guided-shift.md#en) shows each expected result and explains how to resume.

![Guided shift before the first check](shift-en.png)

**Full sample.** In a separate empty session choose **Load sample** and **Open support-mcp**. Ten embedded CLI reports yield 14 cases, five with reviews and two reopened. This path already includes the later evidence.

Open **Advisories** and look for **DEMO-MCP-01**. Review the three owners separately. One case reopened. For the second, confirm whether the previously affected version is still running before upgrading. The third version has never been confirmed. A fresh workspace also offers [four exercises](../../../docs/enterprise/guided-exercise.md). **MCP cases** traces the same calls across cases. **Shared service** compares two agents on one deployment. Use `/` to [find another page](../../../docs/enterprise/workbench-modules.md).

After the seventh step, [check the two cases against independent business receipts](../../../docs/enterprise/shift-impact.md#en). To investigate a different issue, start a fresh session and [trace a EUR 15 overage](../../../docs/enterprise/combined-checks.md#en) from the scheduled payment checks to the payments team.

## Import reports and retain progress

Choose **Import Go reports** to select one or more synthetic JSON outputs from `risk behavior`, `perimeter`, `supply`, `perimeter-verify` or `supply-verify`. Skip the manifest and source exports. Use a new, empty session. Choose files from the [embedded report directory](../../../go/internal/enterprise/workbench/sample) or generate a fresh set with the replay script below. Import [discovery](../../../go/internal/enterprise/workbench/sample/ingress-discovery.json) first. Add [repair](../../../go/internal/enterprise/workbench/sample/ingress-mcp-repair.json) and then [recurrence](../../../go/internal/enterprise/workbench/sample/ingress-recurrence.json). The list refreshes automatically. Loading all samples first would make these imports duplicates.

Go checks the report schema, scope, identity, time order and review consistency. These checks cannot authenticate the sources. A failed batch leaves all cases unchanged. Duplicate content retains the first original. A collection holds up to 32 reports, 8 MiB each and 32 MiB in total. Refreshing preserves the session. The default local session is for one operator and resets at shutdown.

Enable [a persistent workspace](../../../docs/enterprise/local-workspace.md) with `--state` to retain cases and verification history across restarts. Results marked **Temp** need fresh inputs. Scope and role restrictions can change available evidence and actions. The example access policy admits 13 of the 14 cases. The CRM exercise uses a separate scope.

Read the [evidence handoff guide](../../../docs/enterprise/evidence-delivery.md) to assign a case and inspect the difference between a read, an acceptance and a receipt. Try [repair drafts](../../../docs/enterprise/repair-drafts.md) on the separate CRM sample.

If a reply goes missing, use **Risk list → Check for existing reports** and select the same files. [Compare without importing](../../../docs/enterprise/import-receipts.md#en) before deciding whether to retry. The latest publication can come from another session.

## Recalculate a repair from a case

1. Open **support-mcp** and choose **Verify the repair**. At 12:21 UTC the Go verifier checks the effective gateway revision, independent observation and both authorization outcomes. That review recommends closure. The header retains the later reopened state.
2. Choose **Verify with follow-up** to include the 12:31 UTC rollback and see the case reopen. Try the supplier rollback on **mcp-live**. Repair evidence is also available for **agent-admin**, **model-live** and **plugin-live**.
3. Open **Verification runs** to inspect each result, input digest and original report. Identical reports are stored once. Every completed calculation gets a run record, up to 256 per case per session. For **T-17**, use the [refund comparison](../../../docs/enterprise/refund-review.md) to reconcile two ¥60 refunds with a ¥100 approval. Check duplicate records, missing ledger evidence, late revocation and reversal. Comparisons leave the original case intact.

On the original T-17, [compare the two timelines](../../../docs/enterprise/refund-timeline.md#en). New evidence can change a decision even when the business cutoff stays fixed. The eight checks use two temporary databases of embedded synthetic events. The service removes them on return. The review does not add a comparison to the case.

For an ingress or supplier case, use **Download sample evidence** as a template. **Verify my evidence** accepts one synthetic `catchclaw.workbench-review-input/v1` JSON file up to 8 MiB with a scoped `policy`, 1–32 raw `exports`, one `change`, `before_at`, `at`, optional `follow_at` and `max_age_ms`. Use RFC 3339 timestamps. Each timestamp is both the effective and knowledge cutoff. The policy's output directory is unused.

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
