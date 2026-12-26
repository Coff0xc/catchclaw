# 从部署编号找回入口案 · Find a case by deployment

[#279](https://github.com/Coff0xc/catchclaw/issues/279) · [检索逻辑 / Lookup](../../go/internal/enterprise/workbench/deployment_lookup.go) · [浏览器走查 / Browser exercise](../../scripts/workbench-deployment.mjs) · [当前归属 / Owner](current-owner.md)

## 用已载入的清单试一次

打开工作台，选择 **加载合成样例**。在风险列表、修复复核列表或全部待办中输入 `deployment-support-mcp`。匹配项标出 **部署 · deployment-support-mcp**。进入 `support-mcp`，查看当前原件中登记的部署编号。清空搜索后恢复该列表及其他筛选条件下的首屏。只读清单支持风险与复核两张列表，交互工作区另有分诊队列。

**搜索的是已载入证据中的当前映射。** 以租户、区域、环境、连接器和入口 ID 为边界，先取最近生效时刻，再取该时刻最新的已知记录。两个时刻均相同且有多个绑定时，保留原案，不把任何一个部署当作当前匹配。较新记录缺失绑定、归属或有效登记引用时，旧部署同样不再参与匹配。缺外部观测但有独立资产清单的入口仍可检索。时效按原报告的截止时间和允许证据年龄核对，无法据此确认查询当下的线上状态。

供应链原案的标题已经是部署 ID。它与任务、入口名和责任人继续按文本匹配，历史标题仍可查。部署提示只解释新增的入口匹配。历史原件里的旧编号不会被当作当前入口的别名。单份报告未提及另一入口不能证明该入口已撤销。

## Resolve an ID without crossing bindings

Load the complete sample. Search for `deployment-support-mcp` in Cases, Reviews or the interactive triage queue. Follow `support-mcp` and compare the deployment label with the registered asset in its original report. Clearing the text restores the first page under the remaining filters. The read-only manifest supports both case lists.

Search uses the latest explicit evidence for each endpoint within its tenant, region, environment and connector. Effective time precedes knowledge time in this ordering. A tie between bindings, an unresolved owner or a missing inventory citation suppresses the alias. A missing external result alone does not. Evidence age is evaluated at the report cutoff. There is no live lookup. Older reports remain accessible by case. Supply case subjects already identify their deployments and retain ordinary text search.

The browser opts in to a map from case IDs to current ingress deployment IDs with `X-CatchClaw-Deployments: current` on the normal summary route. It uses one authorized snapshot and no additional fetch. The ordinary list, home and manifest schemas are unchanged by default. A triage search returns a deployment explanation only for a matching ID. Paging with a superseded revision requires a refresh. Reverting the UI and reader removes this lookup without a state migration.

## 复测 · Verification

- Five [Go tests](../../go/internal/enterprise/workbench/deployment_lookup_test.go) cover read-only and interactive access, two tenants, simultaneous bindings, missing inventory, stale evidence, a replacement, 20 concurrent readers, all 20 triage pages of 500 entries and restart. Three shuffled repetitions passed.
- `--handoff-only` includes six search views across the three lists in English and Chinese. `--scale` uses the [generated reports](workbench-browser-scale.md). In the 500-deployment, three-report case, the additional eight views search for `deployment-0493` in the case list and triage queue at 390 and 1,440 pixels in both languages. Each opens `scale-0493` and checks the original artifact. The generated reports contain no repair reviews.
- 31 个交接布局和 80 个多部署布局均通过。原有列表基准计时使用入口名。部署 ID 查找单独验收，不将原先的数字用作新增功能的性能数据。

```sh
go -C go test -mod=readonly -count=3 -shuffle=on -run '^TestDeploymentLookup' ./internal/enterprise/workbench
node scripts/workbench-smoke.mjs --bin <standalone-executable> --handoff-only
node scripts/workbench-smoke.mjs --bin <standalone-executable> --scale <generated-report-directory>
```
