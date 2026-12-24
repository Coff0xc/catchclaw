# 工作台如何判断案件是否可以关单

工作台按租户、区域、环境、连接器和对象身份聚合证据。入口还绑定路由和接入标识，供应链还绑定部署、依赖槽位、来源和公告。一个报告保留一条历史记录。包含随访的复核报告会同时参与基线、回读和随访三个时间点的计算，单独导入时也能重建复发过程。

## 读取案件

`GET /api/cases` 和 `GET /api/cases/{id}` 都返回 `lifecycle`。判断当前能否建议关单时直接读取 `lifecycle.close_recommended`。字段缺失、证据不足或证据矛盾时均不得关单。旧字段 `reviewed` 只表示历史上做过复核，事件里的 `review.close_recommended` 只代表当次结果。

| 字段 | 含义 |
| --- | --- |
| `observation` | 最近一次实际观测，例如 `expected` 或 `fixed` |
| `risk` | 案件层面的风险结论，取 `confirmed`、`clear` 或 `unknown` |
| `state` | `monitoring` 表示仅观察，`open` 表示已发现风险，`pending_verification` 表示待复核或待人复审 |
| `verification` | 最近一次复核的结论，尚未复核时省略 |
| `round` | 从 1 开始，每次证实复发加 1 |
| `reason`、`conflict` | 当前处置原因及是否存在未解决的证据矛盾 |

## 判定与复核

[`risk.Project`](../../go/internal/enterprise/risk/projection.go) 按生效时点 `at`、获知时点 `known_at` 从早到晚重放。相同双时点的报告先比较实际配置、版本和复核结论，再计算处置。上传顺序和文件名不决定案件结果。

| 证据变化 | 结果 |
| --- | --- |
| 已有风险，随后普通观测正常 | 保留原风险，转入待复核，原因是 `verification_required` |
| 正常观测与同一时点的复核回读一致，版本、独立来源和业务用例均通过 | `verification_passed`，可以建议关单，仍需人工复审 |
| 同一时点的配置、版本或复核结果矛盾 | `conflicting_reports`，挂起。后续普通正常观测无法消除矛盾 |
| 缺少证据或业务验证失败 | `evidence_incomplete` 或 `verification_failed`，均不建议关单 |
| 复核通过后出现新的运行证据，确认同一风险复发 | `risk_recurred`，重开并保留前一轮证据。旧变更的随访不能覆盖新一轮风险 |

本次收紧了入口随访的版本要求。若原业务用例通过时生效的是 `gateway-v2`，随访看到配置正常的 `gateway-v3`，CLI 和工作台都会返回 `needs_evidence`，原因为 `follow_up_revision_requires_review`。新版本需要重新验证业务结果。同版本正常随访可维持建议，确认风险复发时优先重开。

## 信任边界与兼容性

本地工作台处理合成报告。导入时重算内核案件标识，核对角色、登记来源、批次引用、时间窗口、业务用例和结论的一致性。报告内部自洽无法证明来源真实。独立复算需要原始导出、授权策略和变更记录。工作台不自动关单。权限案件台账依据策略确定复审人，并通过 [`risk.ReviewState`](../../go/internal/enterprise/risk/projection.go) 校验复审人与执行人分离，才可记录 `verified_closed`。

`--check` 继续使用原 JSON 结构，内置 14 案的输出有逐字节回归测试。可在 `go/` 下运行以下命令。

```sh
go test -count=1 ./internal/enterprise/risk ./internal/enterprise/ledger ./internal/enterprise/workbench
go test -count=1 ./internal/cli -run '^Test(RiskPerimeter|RiskSupply|RiskVerify|RiskWorkbench)'
```
