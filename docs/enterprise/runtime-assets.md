# 实时 AI 资产中心 / Live AI asset center

[资产契约 / Asset contract](live-asset-contract.md) · [索引与恢复 / Index and recovery](runtime-asset-index.md) · [运行时工作台 / Runtime desk](runtime-workbench.md) · [现场工作区 / Field workspace](field-workspace.md) · [Kubernetes / Docker](local-asset-catalogs.md) · [Ollama](local-model-catalog.md) · [MCP 配置 / MCP configurations](local-mcp-catalog.md) · [持续接入 / Continuous intake](runtime-asset-spool.md) · [显式资产关系 / Asset relations](runtime-asset-relations.md)

## 从安装到可见资产 / Start from an installation

使用已有防御套件或从当前代码构建 `catchclaw-runtime`。按[实时工作台演练](runtime-workbench.md#用现有演练开始--start-with-the-existing-exercise)初始化新目录，使用 `reviewer-demo` 连接；选择资产页和 `prod-sim / crm-a` 范围。实际 Go 内核从接受的旧版目录构建资产，显示 AI 类型、原始来源、责任归属及补证提示。用 `crm-reader` 连接时资产入口不可见。

Build the runtime from this source revision or use a distribution that includes the asset center. Use the existing runtime-desk synthetic exercise in a fresh workspace. Connect as `reviewer-demo`, choose Assets and select `prod-sim / crm-a`. The Go kernel projects the accepted directory into an asset with its classification, origin and ownership review. The CRM reader lacks the separate asset capability.

For an authorized deployment, follow [field provisioning](field-workspace.md). Register a source for the appropriate environment and connector using `catchclaw.ai-asset-inventory-export/v1` or the compatible directory format. Register an independent consumer with the same scope and at least `status` and `assets`. Give `operations` to operators who need checkpoint health. Enable the field desk and opt in to continuous asset computation with `background_asset_interval_ms` (100–600000 milliseconds; zero or omission disables it). Set the source freshness bound based on the authorized export schedule. Supply real authority references and grant windows rather than the synthetic example values.

正式接入按[现场登记](field-workspace.md)操作。为对应环境与连接器登记获准目录，使用新版资产导出格式或兼容的旧目录；人员消费者单独授予 `status`、`assets`，运维人员可另授 `operations`。开启现场工作台，按实际报送周期设置新鲜度上限，使用 `background_asset_interval_ms` 启用后台持续计算（100–600000 毫秒，0 或省略关闭）。按[本机接入契约](live-feed.md)从序号 1 开始报送。样例 [inventory.json](../../examples/enterprise/live-assets/inventory.json) 展示合成混合资产与冲突的输入结构。

## 资产页与补证 / Asset review

- 选择已授权的范围。资产记录包含来源、原生标识、类型、分类理由、生命周期、已报责任人、运行版本、观测和收据时间，以及不可变来源运行引用。
- 可选填写 UTC 业务截止时间与获知截止时间，后者需不早于前者。页面以固定的两时钟截止时间、收据代次和配置修订分页。来源或授权发生变化时，重新读取第一页。每个来源的积压、授权、缺页和新鲜度单独展示。
- 内核对未能判定 AI 属性、分类证据冲突、责任人未获确认、AI 或支撑组件版本缺失及生命周期未知给出补证事项。规则有确定的版本和摘要；资产及规则的组合构成稳定事项 ID。修订本身保留当前观测引用。退役状态和缺证不自动推断漏洞修复。
- `complete`、`index_ready` 与 `coverage_fresh` 分别说明接收范围、投影进度和本次页面采集时的新鲜度。后续手动或自动状态刷新还会核对当前授权、来源进度和新鲜度。仅新鲜度过期时更新资产覆盖提示，保留已选择的历史截止、观测、收据详情和键盘焦点；授权、来源头或视图变化则撤下原页面并按当前权限重新读取。只有当前授权来源的连续已接收证据可用于页面，未知的资产或源数据仍需独立补齐。

The asset desk shows source, native identity, type, classification reason, lifecycle, reported owner, running version, observation and receipt times, and source-run references. It exposes effective and knowledge cutoffs, fixed-generation pagination, and source-specific freshness and incomplete-state notices. The review profile identifies unresolved classifications, classification conflicts, unconfirmed ownership, unknown versions of AI/supporting assets and unknown lifecycle. Each item has a stable asset-and-rule identifier and a current observation reference. Confirm the corresponding evidence with an accountable operator before using it for remediation. The result digest identifies the returned result; it is not a source signature.

The asset page's `coverage_fresh` describes its capture time. On each subsequent automatic or manual status refresh, the desk checks the selected scope and source heads against the current registration and status. When the receipt age alone exceeds the configured bound, the asset coverage notice changes to stale while the selected history and its original receipts stay visible under the current grant. The pinned page and its digest remain the original result. If current authorization, source heads or the view revision changes, the desk removes affected rows and history and reads the currently permitted view again. As with other live indicators, pause automatic refresh only while carrying out a deliberate review and use manual refresh for the latest status.

## HTTP API

`POST /v1/runtime/assets` uses the same bearer, consumer ID and generation headers documented in [runtime-service.md](runtime-service.md). It requires an active `assets` capability, an exact tenant and region, and an authorized scope:

```json
{
  "tenant_id": "my-tenant",
  "region": "my-region",
  "scope": {"environment":"development","connector":"owned-agent"},
  "limit": 50
}
```

Optional `at` and `known_at` must be UTC timestamps. Provide `at` whenever specifying `known_at`. The default is a current view. For the next page send the returned `next_after` as `after_id`, both returned cutoffs unchanged, and decimal strings for the returned `generation` and `config_revision`. The server reports a changed view with HTTP 409; restart pagination. It refuses missing authorization and mismatched scope. The response is bounded and includes index readiness, source coverage, asset and review-rule digests, and per-asset review items. No raw credential-bearing source document is returned.

## 资产版本历史 / Asset version history

资产页中展开指定资产的详情，选择“版本历史”，即可在本页查看该来源历次已接纳的观测。记录按观测时间、收据时间、收据代次和观测 ID 倒序排列，包含运行版本、已报生命周期和责任、观测与获知时间、原始证据引用、收据序号及代次。每次展示最多十项，使用“更早版本”翻页，再次选择“版本历史”可回到第一页。它沿用当前资产页的双时钟截止、接收代次及配置修订。当前来源授权、接收进度或查询视图变化后，请重新读取资产页。

Open an asset's details in the desk and select **Version history**. The panel shows accepted observations from that source, most recent first, including reported version, lifecycle, ownership, observation and receipt times, receipt sequence and generation, and original references. Select **Older versions** to continue or select **Version history** again to restart. The panel reads ten versions at a time from the same pinned inventory view. An explicit retired observation is shown as reported. Missing observations alone cannot establish retirement.

`POST /v1/runtime/assets/history` requires the same `assets` capability, tenant, region and exact authorized scope as the inventory page. Provide the selected row's `source_id` and `asset_id`, including for legacy directory assets whose original native identifiers contain spaces, slashes, Unicode or other characters outside the evidence-reference profile. The stable ID preserves the existing source-local identity. An initial request can omit all cutoffs and revision pins. For a view already shown in the desk, carry both cutoffs and revision pins from that page:

```json
{
  "tenant_id": "my-tenant",
  "region": "my-region",
  "scope": {"environment":"development","connector":"owned-agent"},
  "source_id": "owned-inventory-source",
  "asset_id": "sha256:<asset identifier from the inventory>",
  "at": "2026-01-15T10:00:00Z",
  "known_at": "2026-01-15T12:00:00Z",
  "generation": "42",
  "config_revision": "7",
  "limit": 10
}
```

The response has schema `catchclaw.runtime-asset-history/v1`. It includes the selected asset and source metadata, both cutoffs, receiver generation, configuration revision, classification digest, index readiness, coverage, result digest and an array of `versions`. Each returned version carries the existing asset projection and the resolved original `receipt_sequence` and `receipt_generation` as decimal strings. Continue with `next_before` as `before`, retaining the original exact asset, scope, both cutoffs and decimal revision pins. The bounded cursor includes a version key and a checksum of the original tenant, region, scope, source, asset, normalized cutoffs, both revisions and anchor. The server checks the cursor's view consistency, source authorization and visible original receipt independently on every page. A view changed by the receiver or configuration returns HTTP 409. Invalid or mismatched continuation parameters return HTTP 400. Unavailable or inconsistent storage returns HTTP 503.

默认每页 50 条，最大 200 条、约 2 MiB 投影数据，在限定的 8192 个历史索引键读取预算内处理。游标只在还存在可见的更早版本时返回。若超过读取预算，返回空版本列表并标明 `query_budget_exceeded` 和 `complete: false`。未登记来源会被拒绝；来源当前撤权、缺页、未覆盖或索引尚未就绪时不返回该来源的历史版本。历史时点不得绕过当前授权。版本读回检查原始收据的序号、运行、获知时间、代次与当前来源已核验进度。沿用现有数据库和有限派生索引追赶机制，原始收据保持不变。

The server defaults to 50 versions and caps a page at 200 versions, about 2 MiB of projected data and 8192 history index keys. It returns a continuation only when another eligible version exists. A budget-exhausted result explicitly reports incomplete coverage and contains no versions. Current source withdrawal, gaps, missing known coverage or an index still catching up suppress unavailable history. Reading may advance the existing bounded derived-index catch-up; accepted original receipts remain unchanged. Each published version resolves to an original receipt within the current verified source head. The cursor checksum provides consistency, while authorization and source lineage remain independently enforced.

### 本机验证 / Local verification

With independent synthetic inputs, the historical projection matched direct replay of original accepted receipts across 270 versions and a store restart. Tests cover delayed knowledge, repeated observations, explicit retirement, identical native IDs from separate producers, legacy Unicode identifiers, changed cursor pins, withdrawn sources, inconsistent receipt identity and source-head rollback with the original record retained. The loopback HTTP test covers authorization, configuration revision and the actual continuation, and a real local Chrome run exercised both synthetic and field-fixture asset journeys, including the version-history panel. See [focused Go output](benchmarks/ap09-asset-history-focused.txt), [package test output](benchmarks/ap09-asset-history-packages.txt), [JavaScript checks](benchmarks/ap09-asset-history-js.txt) and [browser checkpoints](benchmarks/ap09-asset-history-browser.txt).

Reproduce the checks from `go/`:

```sh
go test -mod=readonly -count=1 ./internal/enterprise/livefeed ./internal/enterprise/runtimeapi ./internal/enterprise/runtimeweb ./internal/enterprise/assetgraph ./cmd/catchclaw-runtime
go vet ./internal/enterprise/livefeed ./internal/enterprise/runtimeapi ./internal/enterprise/runtimeweb
node --test internal/enterprise/runtimeweb/testdata/runtime-test.mjs
```

For the browser journey set `CATCHCLAW_RUNTIME_BROWSER=1`, set `CATCHCLAW_RUNTIME_CHROME` to the local Chrome executable, optionally create a screenshot directory and assign its absolute path to `CATCHCLAW_RUNTIME_SCREENSHOT_DIR`, and run `go test -mod=readonly -count=1 -v -run '^TestRuntimeBrowser$' ./internal/enterprise/runtimeweb`. The [initial browser attempt](benchmarks/ap09-asset-history-browser-setup.txt) stopped the synthetic journey before its first checkpoint because the optional screenshot directory had not been created. The field-fixture journey passed. With the directory created, the repeated complete run passed all 13 checkpoints.

## 验收范围 / Acceptance boundary

本版本支持已登记资产目录在本机的持续投影、精确范围读取、来源失效后撤下不可用记录、固定窗口分页、来源内版本历史及补证工作项。原始目录报送的上游完整性、真实责任与生命周期证明、跨来源实体归并与规模化关系登记、统一补丁/资产流程、持久案件与独立关单仍需各自验收。按 [#333](https://github.com/Coff0xc/catchclaw/issues/333) 跟踪，现场数据和真实容量分别由 #43 和 #80 记录。上述独立合成验证不计入真实现场验收。

This delivery supports registered directory ingestion, recoverable local projection, scoped reads, withdrawal of inaccessible observations, source-local version history and evidence review. Source completeness, independently verified accountability and lifecycle, cross-source identity reconciliation at scale, unified asset-to-patch recommendations, persisted cases and independent remediation closure have separate gates in the master plan. Track field evidence and capacity in #43 and #80. These independent synthetic checks are separate from field acceptance.
