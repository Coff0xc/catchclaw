# 离线导出的地域限制 · Regional controls for offline exports

[#218](https://github.com/Coff0xc/catchclaw/issues/218) · [#28](https://github.com/Coff0xc/catchclaw/issues/28) · [判定代码](../../go/internal/enterprise/residency/decision.go) · [工作台接入](../../go/internal/enterprise/workbench/residency.go)

在本机用合成工作区演练。备份、恢复、待核审计页和最小化支持计数共用一次用途与证据类型映射。接收地点及其区域由本机运维人员登记。路径检查只能确认本地指定目录，无法证明物理位置或法律合规。所有操作均留在本机，没有外部投递。

These four offline operations use one decision function and the workbench's existing administrator checks. A local operator designates each destination and its region. Directory validation cannot establish physical location or legal compliance. The exercise uses synthetic data and performs no network delivery.

| `--recovery` | `purpose` | `evidence_class` | 同区 / Same region | 跨区 / Cross-region |
| --- | --- | --- | --- | --- |
| `backup` | `backup` | `workspace_snapshot` | `snapshot.bin` | 拒绝 / Denied |
| `restore` | `restore` | `workspace_database` | `workspace.db` | 拒绝 / Denied |
| `audit-page` | `audit` | `audit_page` | `audit-page.json` | 拒绝 / Denied |
| `support-counts` | `support` | `support_counts` | 需授权 / Grant required | 仅授权计数 / Explicit counts grant only |

## 一次跑通 · Run the self-contained exercise

在仓库 `go` 目录运行。使用本机 Go 工具链与已缓存的模块。测试在私有临时目录中创建受保护的合成工作区、短期管理员许可和两个本地接收目录。它从当前源码编译独立工作台，运行真实命令及其固定的只读子进程。无需客户材料、服务或浏览器。

Run from the repository's `go` directory with Go and the module cache already installed. The opt-in smoke test creates temporary synthetic policies, a scoped workspace and two local destinations. It builds the standalone binary from this checkout. No customer input, web server or browser is required.

```sh
GOTOOLCHAIN=local GOPROXY=off CATCHCLAW_RESIDENCY_SMOKE=1 \
  go test -count=1 -v -run '^TestResidency' ./internal/enterprise/residency ./internal/enterprise/workbench
```

```powershell
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'off'
$env:CATCHCLAW_RESIDENCY_SMOKE = '1'
go test -count=1 -v -run '^TestResidency' ./internal/enterprise/residency ./internal/enterprise/workbench
```

本机 Go 1.27.5、Windows amd64 实测中，独立命令拒绝三种跨区明细请求，通过同区备份、恢复、审计页核对以及跨区计数。工作台受限样例的标准输出与唯一的 `support-counts.json` 逐字节一致。三个整数分别是案件数、原始报告份数和持久化分析输入份数。

The local Windows amd64 run with Go 1.27.5 denied all three cross-region detail requests. The same-region backup, restore and page checks passed. The only cross-region file and stdout contained the same three integer counts for cases, source reports and stored analysis inputs.

```json
{"case_count":13,"report_count":9,"analysis_count":1}
```

## 接收方设置 · Receiver setup

1. 按[离线备份说明](workbench-recovery.md)准备已停止的授权合成工作区、独立的私有访问策略及单行管理员令牌文件。保持定时检查关闭。以下示例使用 `./state`、`./private/access.json`、`./private/admin.token`，以及 `example-enterprise / eu-demo / prod-sim`。若要复核审计页，在停机前按[审计交付说明](audit-export.md)冻结一页，独立保留其 `batch_id`，暂不提交回执。
2. 在运维控制的私有父目录下分别建立接收根目录。各根目录须互不重叠，使用完整、规范、无链接别名的本地路径。每次目标必须是登记根目录下尚不存在的直接子目录。源工作区旁需要私有暂存空间，接收方文件系统需支持硬链接。Unix 私有文件仅限所有者访问。Windows 须自行核准父目录权限。
3. 在访问策略文件名后附加 `.residency.json`，例如 `access.json.residency.json`。通过独立可信配置提供该文件原始字节的 `sha256:` 摘要，保留前缀。源报告、快照和导出请求均不能指定这份文件或授予管理员权限。

Prepare a stopped, scoped synthetic workspace using the [recovery procedure](workbench-recovery.md). Keep its policy and admin token separate. For an audit replay first freeze a page through the [audit workflow](audit-export.md) and retain its `batch_id` without acknowledging it. Use private, disjoint local directories with hard-link support and a fresh direct child for each publication. Provision the exact sidecar file beside the access policy and pin its raw SHA-256 independently. The sidecar supplements the current administrator grant. It grants no access by itself.

以下 PowerShell 片段仅在已核准的本机合成目录内创建新文件。策略文件与摘要在此由同一运维人员生成，方便复演。实际控制面需要独立保管批准的摘要，不能把导入文件当作信任来源。

This PowerShell example creates a private synthetic sidecar for the local operator. Use the generated digest only for this demonstration. An independently managed approval process must own the pinned digest in any deployment.

```powershell
$ErrorActionPreference = 'Stop'
$private = (Get-Item -LiteralPath './private').FullName
$access = Join-Path $private 'access.json'
$token = Join-Path $private 'admin.token'
$sidecar = "$access.residency.json"
$vault = Join-Path $private 'vault-eu'
$counts = Join-Path $private 'counts-us'
New-Item -ItemType Directory -Path $vault,$counts | Out-Null
$now = [DateTime]::UtcNow
$start = $now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
$end = $now.AddHours(1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
$policy = @{
    schema = 'catchclaw.workbench-residency/v1'
    mode = 'synthetic'
    scope = @{tenant_id='example-enterprise'; region='eu-demo'; environment='prod-sim'}
    sites = @(
        @{id='vault'; region='eu-demo'; directory=$vault}
        @{id='totals'; region='us-demo'; directory=$counts}
    )
    grants = @(
        @{site_id='vault'; destination_region='eu-demo'; purpose='backup'; evidence_class='workspace_snapshot'; not_before=$start; expires_at=$end}
        @{site_id='vault'; destination_region='eu-demo'; purpose='restore'; evidence_class='workspace_database'; not_before=$start; expires_at=$end}
        @{site_id='vault'; destination_region='eu-demo'; purpose='audit'; evidence_class='audit_page'; not_before=$start; expires_at=$end}
        @{site_id='totals'; destination_region='us-demo'; purpose='support'; evidence_class='support_counts'; not_before=$start; expires_at=$end}
    )
}
$raw = [Text.Encoding]::UTF8.GetBytes(($policy | ConvertTo-Json -Depth 6 -Compress))
$file = [IO.File]::Open($sidecar,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try { $file.Write($raw,0,$raw.Length) } finally { $file.Dispose() }
$env:CATCHCLAW_RESIDENCY_SHA256 = 'sha256:' + (Get-FileHash -Algorithm SHA256 -LiteralPath $sidecar).Hash.ToLowerInvariant()
$scopeArgs = @('--tenant','example-enterprise','--region','eu-demo','--environment','prod-sim','--access',$access,'--token-file',$token)
```

## 验证与回退 · Verify and recover

在同一终端运行。恢复需要独立保留的可信备份回执中 `snapshot_digest` 的原值。这里直接使用刚刚成功生成的本机合成回执。下一次演练应使用新路径。只读回退生成独立副本，原工作区仍保留。

In the same terminal, verify the backup and restore it into a new directory using its retained receipt. Keep the original workspace. Each subsequent attempt needs a new path. Never derive the expected digest from an incoming snapshot.

```powershell
$backup = go run -mod=readonly ./cmd/catchclaw-workbench --recovery backup --source ./state --target "$vault/copy-01" --site vault @scopeArgs | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or !$backup.verified) { throw 'Backup failed' }

go run -mod=readonly ./cmd/catchclaw-workbench --recovery restore --source "$vault/copy-01" --target "$vault/reopened-01" --site vault --expect $backup.snapshot_digest @scopeArgs
if ($LASTEXITCODE -ne 0) { throw 'Restore failed' }

go run -mod=readonly ./cmd/catchclaw-workbench --recovery support-counts --source "$vault/reopened-01" --target "$counts/set-01" --site totals @scopeArgs
if ($LASTEXITCODE -ne 0) { throw 'Counts denied' }
Get-Content -LiteralPath "$counts/set-01/support-counts.json"

go run -mod=readonly ./cmd/catchclaw-workbench --recovery backup --source ./state --target "$counts/forbidden" --site totals @scopeArgs
if ($LASTEXITCODE -eq 0 -or (Test-Path -LiteralPath "$counts/forbidden")) { throw 'Expected denial' }
```

最后一个命令是反例，必须失败。若停机前已留存待核页的 `batch_id`，再通过独立可信渠道给当前终端设置 `$env:EXPECTED_BATCH_ID`。下列操作仅复验并复制当前待核页，保留原有页序。已确认、标为失败、摘要不一致或缺少的页都拒绝。必须由原有交付流程处理重试和确认。

The last backup must fail. If a pending page exists, provide its previously retained `batch_id` as `EXPECTED_BATCH_ID`. The following commands recheck the frozen page without changing the sender cursor. A missing, failed, acknowledged or mismatched page is rejected. Retry and acknowledgement remain with the original audit workflow.

```powershell
go run -mod=readonly ./cmd/catchclaw-workbench --recovery audit-page --source ./state --target "$vault/page-01" --site vault --expect $env:EXPECTED_BATCH_ID @scopeArgs
if ($LASTEXITCODE -ne 0) { throw 'Page unavailable' }
go run -mod=readonly ./cmd/catchclaw-workbench --audit-receipt "$vault/page-01/audit-page.json"
```

## 判定、异常和范围 · Decisions and limits

- 操作决定用途和证据类别。策略将源租户、区域、环境与站点目录、目的区域和 UTC 授权窗口一起核对。窗口包含开始时刻，不包含结束时刻。策略不超过 64 KiB、32 个地点和 128 条授权。每个地点与用途、证据类别组合只允许一条授权。文件损坏、名称重复、范围不符、用途不明、授权失效或私有文件缺失都会拒绝。
- 有固定摘要、策略文件或 `--site` 任一项时，三者必须齐全。只有三者都不存在时，原有本机 `backup` 和 `restore` 使用兼容路径。两个新增操作始终要求完整指定。原有工作台管理员权限、授权时效、目录撤权和快照校验仍然生效。
- 目标与策略在发布前重新核对。指定变更后，用新审批的文件及摘要重新开始，禁止复用先前检查结果。失败或中断时继续保留源文件与上次有效副本。隔离任何遗留的 `.catchclaw-recovery-*`、`.catchclaw-projection-*` 或未完成目录，核验后改用新路径。恢复副本不会自动切换运行环境或降低身份目录代次。
- 导出计数或审计页时，完整复算与还原临时库保留在源侧。跨区只允许从[受限数值结构](../../go/internal/enterprise/workbench/residency_export.go)生成的三个计数。原始材料、审计详情、凭据、索引、备份、个体标识与支持跟踪信息均没有跨区输出字段。计数未加入小样本保护，不提供匿名性保证。
- 覆盖面限定为上面的四条离线路径。浏览器本机下载、独立的 `--audit-receipt` 校验、其他 CLI 输出、外部拷贝、挂载位置和网络访问仍需单独控制。工具不能防止拥有本机控制权的人撤下策略与固定摘要。真实部署须另行保护系统时间、运维权限、配置分发、存储位置与转交渠道。

The command derives the purpose and evidence class. The operator policy binds tenant, source region, environment, destination site, directory, destination region and a UTC window inclusive of the start and exclusive of expiry. Duplicate or missing grants, ambiguous sites, changed approval files and damaged input fail closed. The original workbench checks still apply. Any one of the sidecar, its pin or a site flag requires all three. With none configured, the existing local backup and restore behavior remains available. Both new actions always require the designation.

Each operation rechecks the designation and the administrator grant before publication. After a change, obtain the newly approved pin and restart in a fresh location. Retain the last verified copy. Isolate incomplete directories after any interruption. Full replay for a counts handoff stays at the source. The destination accepts only the three numeric fields. Small counts may still disclose information.

The guard covers the four offline routes above. It does not mediate browser downloads, independent receipt checks, other CLI output, filesystem copies, mounted storage or network traffic. A local administrator can remove both policy settings. Independent operational control of configuration, time, storage placement and delivery remains necessary.
