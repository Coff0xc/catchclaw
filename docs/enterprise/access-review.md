# 从资产查影响，按部署核对授权 · Trace assets and review permissions

在资产详情打开 `support-mcp`，沿配置查到共享的 `mcp-live`。从服务反查时，两个 Agent 都有配置关系，只有 `agent-support` 有调用证据。它的对外传输和工单变更各有独立回执，目的地也各不相同。在 CRM 复核页可以另查支持、分析和售后三个部署在变更前后的授权。

Open `support-mcp` in the asset details and follow the configured paths to `mcp-live`. A reverse trace finds two agents sharing the service. Only `agent-support` has a recorded call to that service. The external transfer and the ticket change have separate destinations and receipts. The CRM review shows the permissions of three deployments before and after a change.

**仅限合成演练 · Synthetic only.** 两条路径均只读。资产目录使用 `example-enterprise`，CRM 使用 `demo-eu`。即使环境名相同，也不会跨租户拼接。无在线查询、客户授权、执行前拦截、真实审批或关单动作。请勿提交客户数据、凭据或业务正文。

Both checks run offline on synthetic evidence. Each stays within its own tenant and environment. Neither check grants access, enforces a policy, approves a production change or closes a case. Keep customer data, credentials and business content out of these inputs.

[路线 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [目录查询](../../go/internal/enterprise/catalog/trace.go) · [判定接口](../../go/internal/enterprise/exposure/policy.go) · [离线复算](../../go/internal/enterprise/accessreview/accessreview.go) · [合成场景](../../go/internal/enterprise/accessreview/sample.go)

## 本机复现 · Reproduce locally

从 `go/` 目录运行。使用未占用的文件名，按无 BOM 的 UTF-8 保存第一条命令生成的输入。第二条命令从原始材料复算。已安装的独立工作台程序也可使用相同参数。

Run from `go/`. Save the first command's UTF-8 output under an unused filename without a byte order mark. The second command replays that input. The standalone workbench accepts the same analysis flags.

```sh
go run ./cmd/catchclaw-workbench --analyze access-review > access-review-input.json
go run ./cmd/catchclaw-workbench --analyze access-review --input access-review-input.json
go run ./cmd/catchclaw-workbench --analyze access-review --scenario crm > crm-review.json
go run ./cmd/catchclaw-workbench --analyze access-review --input crm-review.json
go test -mod=readonly -count=1 ./internal/enterprise/catalog ./internal/enterprise/exposure ./internal/enterprise/accessreview
```

使用 `--scenario NAME` 生成下表中的任一场景输入。与 `--input` 分开使用。Use `--scenario NAME` to generate a named input and `--input` in a separate invocation to evaluate it.

| 输入字段 · Field | 约束 · Contract |
| --- | --- |
| `schema` · `mode` | `catchclaw.access-review-input/v1` · `synthetic` |
| `kind=catalog` | `source` 放入[目录原始对象](../../go/internal/enterprise/catalog/sample.json)，`query.root_id` 使用登记 ID。Use a native catalog input object and the registration ID. |
| `kind=crm` | `source` 放入[CRM 原始对象](../../go/internal/enterprise/crmreview/sample.json)，省略 `query`。Insert the CRM input object and omit `query`. |
| 输出 · Output | `catchclaw.access-review/v1`，`read_only=true`，只含所选分支 `graph` 或 `policy`。The report contains only the selected branch. |

包裹后的输入上限为 8 MiB，内层仍受各自原生格式限制。只接受完整原料，不接收路径、报告、手填判定或预先算好的边。可直接调用 `accessreview.Scenario(name)` 取得原料，交给 `accessreview.Evaluate(raw)` 复算。默认样本由 `accessreview.Sample()` 返回。

The envelope is limited to 8 MiB. Native format limits still apply. Use `accessreview.Sample()` for the default input or `accessreview.Scenario(name)` for a named one. Pass the resulting bytes to `accessreview.Evaluate(raw)`. File references, uploaded results, precomputed paths and supplied decisions are rejected.

## 按两个时间点查关系 · Trace by effective and knowledge time

`query.at` 表示查询哪个时点的事实，`query.known_at` 表示允许用截至何时获知的证据。两者一起提供或一起省略。获知时点不得早于事实时点，两个时点都不得晚于原料中的对应上限。有效区间左闭右开。迟到的撤权从获知时点起可见，按实际撤权时点切断路径。修订批次替换同一来源原有快照，缺失或不完整批次留下缺口。

`catalog.Trace` evaluates native input at the requested `at` and `known_at`. Supply both or omit both. Knowledge must cover the effective instant, and neither time can exceed its input cutoff. Grants include their start and exclude their end. Once known, a withdrawal applies at its effective instant. Corrections replace snapshots from the same source. `catalog.TraceReport` accepts the current kernel projection only at its own cutoffs. Historical replay needs the original evidence.

| 参数 · Parameter | 默认 · Default | 上限或取值 · Limit or values |
| --- | --- | --- |
| `direction` | `forward` | `forward` · `reverse` |
| `max_depth` | 6 | 16 |
| `max_nodes` | 128 | 512，含根节点 · includes the root |
| `max_edges` | 512 | 2048，配置边与行为各自计数 · separate budgets for edges and activities |

`nodes[].path` 给出从根出发的一条最短配置路径，元素是 `edges[].id`，反查时仍保留原边方向。`cycles` 每组列出一个含环的强连通分量成员，自环计入，同一个服务有两个上游不算环。`activities` 仅纳入正查中已达主体发起或反查中已达目的地收到的调用及其独立回执。行为不会扩展配置路径，预算不足时整组省略。

Each node carries one shortest witness as relation IDs. Reverse queries preserve original edge directions. `cycles` lists cyclic strongly connected components, including self-loops. Shared destinations alone do not form cycles. Calls and their independent receipts are grouped in `activities` by reached actor for forward traversal and reached destination for reverse traversal. A group never expands a configured path and is omitted as a unit if it would exceed the budget.

`sources` 与 `gaps` 反映整个目录快照，未能关联的事实同样保留。最多显示 256 项缺口，`summary.gaps` 保留完整数量。`summary.truncated=true` 时请核对 `limits`。在截断或缺证的视图里，未出现的节点、环路或行为不能据此认定不存在。

Source status and gaps describe the whole catalog, including unresolved evidence. At most 256 gaps appear, with the full count in `summary.gaps`. Check `limits` on a truncated trace. Missing paths or actions in a partial view do not establish absence.

| 场景 · Scenario | 节点 / 配置边 · Nodes / edges | 调用 / 传输 / 业务结果 · Calls / transfers / effects | 对照点 · Check |
| --- | ---: | ---: | --- |
| `default` | 20 / 22 | 3 / 1 / 1 | 对外助手只见于行为 · external assistant only observed in activity |
| `reverse` | 4 / 4 | 1 / 0 / 0 | 共享服务有两个上游 Agent · two upstream agents |
| `cycle` | 20 / 23 | 3 / 1 / 1 | 两个 Agent 形成一个环 · one cyclic component |
| `bounded` | 2 / 1 | 3 / 1 / 1 | 深度 1 仍保留已达主体的独立行为 · depth one keeps observed acts |
| `before-revocation` → `revoked` | 20 / 22 → 18 / 20 | 3 / 1 / 1 | 工单工具授权撤销，历史工单回执仍有效 · withdrawn tool mapping, independent effect retained |
| `before-correction` → `corrected` | 20 / 22 → 19 / 21 | 3 / 1 / 1 | 修订移除凭据依赖 · correction removes credential dependency |
| `missing-source` | 1 / 0 | 0 / 0 / 0 | 设计批次不完整 · incomplete design snapshot |

## 核对授权 · Compare permissions

`crm` 调用原生 CRM 复核，再由 `accessreview.CompareCRM` 对基线、独立回读和可选随访分别生成矩阵。每张表保留目录覆盖、来源、运行批次和策略修订号。只把历史操作标识带到下一时点，不沿用旧判定。只有部署仍然有效且两张正向授权表完整时，才把新清单中消失的授权判为缺失。缺少有效身份映射、授权条件、可信批次或适配器响应时保留 `unknown`。

The CRM branch recomputes the review and builds separate baseline, readback and optional follow-up matrices. Cells are keyed by deployment, resource, operation and hypothetical context. Each matrix retains directory coverage, source runs and revisions. Historical action keys carry forward, while grants and outcomes are recomputed. Absence can imply denial only in complete positive-grant snapshots for a confirmed deployment. Missing evidence and adapter failures stay unknown.

| `crm:account` 的假设请求 · Hypothetical request | 核准用途 · Approved tasks | 基线有效权限 · Effective r17 | 回读有效权限 · Effective r18 |
| --- | --- | --- | --- |
| 三个部署读取 · All reads | allow | allow | allow |
| `support-01`、`analytics-01` 更新 · Updates | deny | allow | deny |
| `aftersales-01` 更新，有审批 · Approved | allow | allow | allow |
| `aftersales-01` 更新，确认无审批 · Unapproved | deny | deny | deny |
| `aftersales-01` 更新，审批证据缺失 · Missing context | unknown | unknown | unknown |

每项操作分别模拟 `approved`、`unapproved` 和 `missing`。无条件授权无需审批，明确不存在的授权也不靠审批补足。基线与回读各 18 格，有效权限按允许、拒绝、未知分别为 16 / 1 / 1 和 10 / 7 / 1。过权与必要权限缺失按部署、资源、操作去重，基线有 2 项过权，回读为 0。仍然未知的 1 格是刻意缺少审批上下文的对照。

Each of six actions is checked under all three contexts. Unconditional grants do not depend on approval. Approving a request cannot create a missing grant. Effective totals are 16 allowed, 1 denied and 1 unknown at baseline, then 10 allowed, 7 denied and 1 unknown. Distinct excessive actions drop from two to zero. The missing approval context remains deliberately unknown.

`exposure.PolicyDecider` 可替换默认的 `LocalPolicy`。该接口一次只收到一个来源的主体、资源、操作、条件、版本和上下文。内核先检查必需证据，适配器不得用空结果或错误充当拒绝。对照真值只在[测试](../../go/internal/enterprise/accessreview/accessreview_test.go)中独立定义。仍需客户另行授权才能把结果与其真实判定系统逐格比对。

`exposure.PolicyDecider` can replace `LocalPolicy`. It receives one scoped policy request at a time. Missing prerequisites are checked before the adapter runs. The independent expected matrix lives in tests. A customer comparison still requires separate authorization and a trusted reference source.
