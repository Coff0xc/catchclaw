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
