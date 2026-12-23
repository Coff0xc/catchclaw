# Risk workbench sample

The workspace uses the actual JSON outputs of the refund, public ingress and supplier CLI workflows. Its manifest explicitly lists the original reports to load. Case grouping uses the tenant, region, environment, connector and applicable deployment binding, supplier origin and advisory. Events use the effective cutoff first and availability cutoff second. Reports with different decisions at both matching cutoffs stay visibly conflicted.

## Reproduce the reports

From the repository root, use Bash or Git Bash for Windows.

```sh
out=$(mktemp -d)
(cd go && go build -o "$out/catchclaw" .)
bash examples/enterprise/workbench/replay.sh "$out/catchclaw" "$out"
"$out/catchclaw" risk workbench --reports "$out" --check
```

The manifest and reports stay in the output directory. `--check` emits normalized case data for independent replay. The sample data is synthetic. [Read the product overview](../../../README.md) or save and open the [offline introductory viewer](demo.html).
