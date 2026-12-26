# 回执重试与更正 · Retrying a receipt

[#277](https://github.com/Coff0xc/catchclaw/issues/277) · [共享读取逻辑 / Reader](../../go/internal/enterprise/sourceview/source.go) · [两条复核路径 / Tests](../../go/internal/enterprise/workbench/source_retry_test.go)

## 哪份证据可以采信

以 `support-mcp` 和 `mcp-live` 两份本机合成修复记录为例。业务来源对同一个批次先报告通过，随后报告失败。原实现按到达顺序得到 `ready_to_close` 或 `failed`。新实现对两种顺序都给出 `needs_evidence`，业务来源显示 `ambiguous_snapshot`，不引用其中任何一条作为有效结果。已记录的历史和已有报告文件保持原样。

| 同一租户、区域、环境、连接器和登记来源下的情况 | 处理方式 |
|---|---|
| 同一批次和页再次送达，规范化输入、运行信息和观测相同 | 只计一次。本地接收时间不影响判断 |
| 同一个运行 ID 改了原始输入、观测、起始时间或完整性 | 该运行是当前候选时挂起。相同起始时刻出现两个运行 ID 也挂起 |
| 有效时刻过早，或当时还不知道第二份回执 | 只看两个截止时刻内的材料，保留历史视图 |
| 当前快照残缺、过期或存在晚于有效时刻的观测 | 保留缺证原因，不回退到旧的成功快照 |
| 来源提交更正 | 用新的批次 ID 和更晚的有效时刻提交完整快照，重新核验归属、版本、业务结果和时效 |
| 一次网页复核文件内重复包含同一运行 | 整次拒收。案件、当前报告和复核历史保持原样 |

复核要求基线早于变更，变更早于回读，随访晚于回读。各阶段的已知时刻不得早于对应的有效时刻，省略时两者相同。基线已知时刻不得晚于变更，随访已知时刻不得早于回读已知时刻。即使缺证暂时无法随访，也要先校验提交的时间。

部署无需迁移数据库。回退到旧版前，请隔离冲突材料，保留双方原件，要求来源提供明确更正。避免把两份矛盾材料交给旧版并据此关单。这里仅处理本机获准的合成导出，运行 ID 和内容摘要本身不能证明来源独立。

## Reading corrections

A run ID identifies a tenant, region, scope, registered source, batch and page. It does not identify the contents. Use the newest visible start time, with the run end bounded by the knowledge cutoff. Conflicting visible copies of the selected ID, including copies that change its start time, leave the case pending. A tie between distinct run IDs also remains unresolved. Exact normalized retries may differ in local ingestion time.

Issue a new, later full snapshot with a distinct batch ID for a correction. A later correction cannot change a historical view taken before it was known. The effective times must progress from baseline through application and readback to optional follow-up. Knowledge defaults to each effective cutoff, cannot precede it and may advance beyond it. Baseline knowledge ends by application. Follow-up knowledge cannot move backwards, even for a pending review.

A single workbench review submission still rejects duplicate run IDs atomically. Existing valid CLI outputs and histories retain their formats. No database migration is needed. Before reverting, keep disputed runs out of the older reader, retain both originals and obtain a corrected export. A digest does not establish independent provenance.

From `go/` run

```sh
go test -count=1 ./internal/enterprise/sourceview ./internal/enterprise/perimeter ./internal/enterprise/supply ./internal/enterprise/workbench
```
