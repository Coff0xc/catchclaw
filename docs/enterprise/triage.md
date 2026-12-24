# 全部待办与观察项 · All work items

[工作台指南](../../examples/enterprise/workbench/README.zh-Hans.md) · [English guide](../../examples/enterprise/workbench/README.md) · [#136](https://github.com/Coff0xc/catchclaw/issues/136)

## 按问题查找

打开「工作概览」，载入内置报告，再从「全部待办与观察项」查看跨模块清单。展开「专项材料」可直接进入任一核对入口。每个模块都保留自己的来源、范围、证据时点和载入状态。没有材料时不会显示成零风险。

- 按对象、任务、规则或责任人搜索。选择「范围」可精确限定租户、区域和环境，选择「责任人 → 未记录」可核对归属。责任人来自本条证据。当前处置轮次的经办人单列，不能用它填补原始归属。
- 复发和已证实的业务异常排在最前。预算超限、证据缺口、待复核和持续观察分别标记。点开对象查看原案或专项依据，展开范围查看生效和获知时点。
- 每个原案只有一行。专项发现按规则、调用或待补证对象单列，不能与案数相加作为事故数。多个发现可能涉及同一次调用。已核实配置依赖、单次调用、业务结果或传输本身不产生风险。只有分析器明确判定的异常、缺口及需要复核的动作进入清单。
- 顶部的案件、专项发现、缺证与责任人缺失数字对应当前工作区全量。后两项可能重叠。筛选栏下的数字为匹配结果。换页时若有新提交，请刷新后再继续。清单不会改变个人已读进度、关闭案件或替责任人接收任务。

## Reproduce the scoped list

Start a fresh, unprotected **synthetic** session and load the built-in cases on Overview. In the individual views, load the default inputs for AI assets, delegated actions, sharing, CRM permissions, usage, inventory and traces, and deployment impact, in that order. Loading the catalog first lets the trace adapter check available bindings. The inputs include two deliberately separate tenant scopes. A protected single-scope session will reject examples outside its boundary.

| Source | Items in this exercise | Meaning |
|---|---:|---|
| Risk list | 14 | Stable case identifiers, including monitoring and review |
| AI assets | 12 | Eight failed controls, two pending checks and two gaps in coverage or ownership |
| Delegated actions | 7 | Five violations and two incomplete chains |
| External sharing | 6 | Findings or missing evidence across eight operations |
| Permission review | 1 | Review the independent recommendation. No close action occurs |
| Usage & budgets | 7 | Current limits exceeded, including deployment and task measures |
| Inventory & traces | 4 | Candidates without enough evidence for a binding or version |
| Deployment impact | 0 | The sample has verified links and no mapping gaps. Links alone do not imply harm |

This specific run yields 14 cases and 37 analysis items. Of the 51 rows, 17 need evidence and seven lack an owner field. Search for `ROUTER-LIVE` to find seven budget findings. Open a delegated action to inspect the call, or filter to the CRM scope and source to find the independent review. An isolated comparison does not change the list. A new catalog input invalidates dependent transient projections. Temporary inputs must be reloaded after restart.

## Local API and limits

The interactive workbench grants `GET /api/triage` and `POST /api/triage` to readers. The latter accepts a bounded JSON filter in the body to avoid putting search terms in URLs. It requires the normal same-origin session header and the current local credential if configured. The manifest-only server exposes neither route.

```json
{
  "page": 0,
  "domain": "usage",
  "group": "limit",
  "scope": {"tenant_id": "example-enterprise", "region": "eu-demo", "environment": "prod-sim"},
  "search": "router-live",
  "missing_owner": false
}
```

The server filters a single immutable in-memory snapshot, with 25 rows per page and at most 160 search characters in a 4 KiB request. Search matches literal substrings of identifiers, raw reason codes, people or supplied bilingual finding labels. It is not a full-text search of the original records. Include the returned `revision` with subsequent pages. Any intervening journal publication or change to the available analysis projections can invalidate the cursor, returning HTTP 409. A fresh request starts at page zero. Independent preview inputs, raw exports, access tokens and receipt bodies are excluded. Summary counts remain workspace-wide for the current reader. The query cost grows with the number of loaded rows. The refund event index and its million-record benchmark measure a separate path.

Run `go test -count=1 -run '^TestTriage' ./internal/enterprise/workbench` from `go/` for pagination, access boundaries, immutable snapshots, missing approvals, source replacement and restart.
