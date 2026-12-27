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
- `complete`、`index_ready` 与 `coverage_fresh` 分别说明接收范围、投影进度和当前新鲜度。只有当前授权来源的连续已接收证据可用于页面，未知的资产或源数据仍需独立补齐。

The asset desk shows source, native identity, type, classification reason, lifecycle, reported owner, running version, observation and receipt times, and source-run references. It exposes effective and knowledge cutoffs, fixed-generation pagination, and source-specific freshness and incomplete-state notices. The review profile identifies unresolved classifications, classification conflicts, unconfirmed ownership, unknown versions of AI/supporting assets and unknown lifecycle. Each item has a stable asset-and-rule identifier and a current observation reference. Confirm the corresponding evidence with an accountable operator before using it for remediation. The result digest identifies the returned result; it is not a source signature.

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

## 验收范围 / Acceptance boundary

本版本支持已登记资产目录在本机的持续投影、精确范围读取、来源失效后撤下不可用记录、固定窗口分页及补证工作项。原始目录报送的上游完整性、真实责任证明、跨来源实体归并与规模化关系登记、统一补丁/资产流程、持久案件与独立关单仍需各自验收。按 [#333](https://github.com/Coff0xc/catchclaw/issues/333) 跟踪，现场数据和真实容量分别由 #43 和 #80 记录。

This delivery supports registered directory ingestion, recoverable local projection, scoped reads, withdrawal of inaccessible observations and evidence review. Source completeness, independently verified accountability, cross-source identity reconciliation at scale, unified asset-to-patch recommendations, persisted cases and independent remediation closure have separate gates in the master plan. Track field evidence and capacity in #43 and #80.
