# Discover external Agent API and MCP ingress risk

[简体中文](README.zh-Hans.md) · [Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28)

This synthetic exercise imports three local exports through `risk import`. The policy assigns each source to a separate authority. The asset directory names the intended exposure, deployment and owner. The gateway reports the effective revision, visibility and authentication requirement. The independent observer reports visibility and authentication at its external vantage point. A private observation records limited reachability from that vantage point. Its authentication value is unknown.

Run from the repository root in PowerShell.

```powershell
$ingressExample = Join-Path ([IO.Path]::GetTempPath()) ('catchclaw-ingress-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $ingressExample | Out-Null
Copy-Item -Path examples/enterprise/perimeter/*.json -Destination $ingressExample
New-Item -ItemType Directory -Path (Join-Path $ingressExample packets) | Out-Null
$ingressPolicy = Join-Path $ingressExample policy.json
Push-Location go
foreach ($source in @('assets', 'gateway', 'external')) {
    go run . risk import --policy $ingressPolicy --source $source --region eu-demo --input (Join-Path $ingressExample "$source.json")
    if ($LASTEXITCODE -ne 0) { throw "Import failed for $source" }
}
go run . risk perimeter --policy $ingressPolicy --region eu-demo --environment prod-sim --connector public-ingress --at 2026-12-20T12:01:00Z
Pop-Location
```

| Endpoint | Expected result |
|---|---|
| `agent-admin` | `confirmed_risk` with `unexpected_public_exposure` |
| `support-mcp` | `confirmed_risk` with `public_authentication_weakened` |
| `approved-api`, `private-mcp` | `expected` |
| `unobserved-mcp` | `needs_evidence` with `external_endpoint_not_observed` |

The exported endpoint ID, binding ID and opaque route reference must match exactly within the operator's tenant, region and connector. Issue a new binding ID when you reuse a route. The first contract expects authentication for every endpoint. It accepts complete, single-page snapshots with explicit collection times. The query uses `--at` as the effective cutoff and `--known-at` as the source availability cutoff. `--max-age` defaults to `24h`. An incomplete newer snapshot, ambiguous binding or absent independent evidence produces `needs_evidence`.

The command reads local synthetic packets. `authority_ref` records the operator's separation of sources. Real deployments require separately authorized data and source attestations. Source observation and run references allow independent replay without credentials, request bodies or customer records in the examples.

## Verify a repair and watch for recurrence

Continue in PowerShell from the repository root using the policy and packet directory above.

```powershell
Push-Location go
foreach ($source in @('gateway', 'external', 'business')) {
    go run . risk import --policy $ingressPolicy --source $source --region eu-demo --input (Join-Path $ingressExample "$source-repaired.json")
    if ($LASTEXITCODE -ne 0) { throw "Repair evidence import failed for $source" }
}
$ingressVerify = @('risk', 'perimeter-verify', '--policy', $ingressPolicy, '--region', 'eu-demo', '--environment', 'prod-sim', '--connector', 'public-ingress', '--endpoint', 'support-mcp', '--before-at', '2026-12-20T12:01:00Z', '--at', '2026-12-20T12:21:00Z', '--change', (Join-Path $ingressExample 'change-support-mcp.json'))
go run . @ingressVerify
foreach ($source in @('gateway', 'external')) {
    go run . risk import --policy $ingressPolicy --source $source --region eu-demo --input (Join-Path $ingressExample "$source-recurrence.json")
    if ($LASTEXITCODE -ne 0) { throw "Follow-up evidence import failed for $source" }
}
go run . @ingressVerify --follow-at 2026-12-20T12:31:00Z
Pop-Location
```

The first verification recommends closure only when the original risk is confirmed, the live gateway readback matches the requested effective revision, the outside observation confirms the intended control, and the independent business export records a successful authorized request and a denied unauthorized request on that revision. Both control and business evidence must postdate the change. A later confirmed regression on the same binding returns `reopened` with the original case ID and the earlier baseline and readback. This follow-up applies to the requested observation cutoff.

On Linux, a built binary can run the full example via `bash examples/enterprise/perimeter/replay.sh /path/to/catchclaw /path/to/output-directory`. The script emits four JSON reports. The independent CI reviewers execute it inside separate network namespaces and compare the reports byte for byte.
