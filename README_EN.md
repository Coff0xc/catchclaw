# CatchClaw · Review an AI risk on your computer

[English](README_EN.md) · [简体中文](README.zh-Hans.md) · [Deutsch](README_DE.md) · [Français](README_FR.md) · [日本語](README_JA.md) · [Русский](README_RU.md)

A team fixed access to an MCP service. Ten minutes later the gateway reverted to an older rule. Follow the evidence in **support-mcp** to see why a successful check can coexist with a reopened case.

The workbench runs locally in English and Simplified Chinese. **Use synthetic data only.** The exercise needs no customer access. It cannot change deployments, close external tickets or demonstrate coverage of a live environment.

The separate [runtime service](docs/enterprise/runtime-service.md#english) accepts authorized event exports, reviews proposed actions and links observed calls across registered platforms. Its guide includes a local synthetic exercise.

[Defensive suite installation](docs/enterprise/suite-release.md) · [Authorized local field workspace](docs/enterprise/field-workspace.md) · [Continuous OTLP intake](docs/enterprise/runtime-spool.md) · [Product acceptance](docs/enterprise/production-readiness.md)

Open the [runtime desk](docs/enterprise/runtime-workbench.md) to inventory authorized AI assets, review their supporting evidence and investigate cross-platform behavior. Import approved [infrastructure](docs/enterprise/local-asset-catalogs.md), [model](docs/enterprise/local-model-catalog.md) and [MCP configuration](docs/enterprise/local-mcp-catalog.md) exports, or run [local supply-chain patch review](docs/enterprise/supply-patch-review.md) for independently registered versions and vendor statements. The [implementation evidence](docs/enterprise/ai-security-platform-iteration-acceptance.md) records the validated scope.

The [ingress posture review](docs/enterprise/perimeter-posture-review.md) reconciles approved asset intent, gateway state and independent existing external observations to assess visibility, authentication, observed restoration and recurrence.

## Start the workbench

Look for `catchclaw-workbench-` followed by `windows`, `darwin` (macOS) or `linux`. Choose `amd64` for 64-bit Intel or AMD processors and `arm64` for ARM64 devices, including Apple silicon.

1. Choose a successful [Workbench packages run](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml) for a commit you trust. Download the ZIP for your system and CPU, plus `SHA256SUMS` from the same run. These unsigned CI artifacts are retained for seven days. The standalone ZIP contains the workbench only. The general CLI is distributed separately.
2. [Check the archive digest](docs/enterprise/workbench-packages.md) before extracting the entire folder. The checksum covers file integrity. Check provenance separately and follow your organization's approval process.
3. Open `Start-CatchClaw.cmd` on Windows, `Start-CatchClaw.command` on macOS or run `./Start-CatchClaw.sh` in the extracted directory on Linux. Keep the terminal running. If the browser does not open, copy the printed `http://127.0.0.1` URL with its port.

If the artifacts have expired, run from the repository root with Go 1.26 or later and the project dependencies available.

```sh
cd go
go run ./cmd/catchclaw-workbench --open
```

## Try a shift from the beginning

In an empty session, choose **Guided shift → Start exercise → Run check**. Inspect `support-mcp`, then return to the exercise for **Verify repair** and **Run follow-up**. Continue with the new entry and the three deployments in `DEMO-MCP-01`. [All seven steps](docs/enterprise/guided-shift.md#en) use local synthetic evidence.

## Review the full sample in a separate session

1. On **Overview**, scroll below the guided exercises. Select **Load sample** and then **Open support-mcp**.
2. Select **Verify the repair**. The evidence at 12:21 UTC supports closure. The header still shows the latest case status.
3. Select **Verify with follow-up**. At 12:31 UTC the earlier gateway rule returned. Compare the results under **Verification runs**.
4. Open **Advisories** and find **DEMO-MCP-01**. One deployment regressed. Check whether the second still runs the affected version before upgrading. The third has no confirmed version.

The default session lives in memory. The optional [T-17 timeline](docs/enterprise/refund-timeline.md#en) creates two temporary databases of synthetic events and removes them on return. Press `Ctrl+C` in the terminal to stop it and discard the session. Closing the tab leaves the process running. Start a fresh session for each [guided exercise](docs/enterprise/guided-exercise.md), including **MCP cases** and **Shared service**. For other workflows, see [importing synthetic Go reports](examples/enterprise/workbench/README.md) and [retaining work locally](docs/enterprise/local-workspace.md).

[Product overview](README.md) · [Evidence limits](docs/enterprise/README.en.md) · [Security](SECURITY.md) · [License](LICENSE)

Earlier editions of this guide are available in the file history.
