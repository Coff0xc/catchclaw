# 一条公告，三个部署 · Advisory handoff

[#28](https://github.com/Coff0xc/catchclaw/issues/28) 和 [#104](https://github.com/Coff0xc/catchclaw/issues/104) 的合成验收使用 `DEMO-MCP-01`。在租户 `example-enterprise`、地域 `eu-demo`、环境 `prod-sim` 和连接器 `dependency-inventory` 下，发布方 `cirrus` 从 `registry-b` 提供的 MCP 服务 `catalog-mcp` 有三个已登记部署。厂商将 `1.3.0` 列为受影响，`1.3.1` 列为已修复，`1.2.0` 列为不受影响。

## 逐步验收

在[工作台](local-workspace.md)选择「供应链公告」。有处置权限时可直接按「载入发现」「载入升级复核」「载入回退」演练。每一步都使用原始 Go 报告，重复载入不会增加复发次数。选择某条部署的「交接摘要」即可预览当案的中英文内容，核对负责人后自行复制。浏览器未授予剪贴板权限时可使用键盘复制。系统不自动发送工单。

In an empty workspace open **Advisories** and step through discovery, the verified upgrade and rollback. Open one deployment's handoff summary and check its scope, owner, evidence window, next action and verification requirements. Viewers cannot export a brief. Operators in a protected workspace cannot export another operator's assigned case. Administrators and reviewers retain access within their authorized scope. The trusted host has no production team directory.

从空的合成工作区开始，按顺序导入下表三份 Go 报告。每次导入后打开同一公告核对。时间为 2026 年 12 月 20 日 UTC。导入完整内置样例时直接看到第三步的最终状态。

| 报告截止时间 | 文件 | 在册 | 已确认风险 | 待补证 | 建议关单 | 其中重开 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 12:05 | [发现](../../go/internal/enterprise/workbench/sample/supply-discovery.json) | 3 | 2 | 1 | 0 | 0 |
| 12:21 | [升级复核](../../go/internal/enterprise/workbench/sample/supply-mcp-repair.json) | 3 | 1 | 1 | 1 | 0 |
| 12:31 | [回退随访](../../go/internal/enterprise/workbench/sample/supply-recurrence.json) | 3 | 2 | 1 | 0 | 1 |

| 交接对象 | 该部署自己的最近证据 | 操作 |
| --- | --- | --- |
| `owner-mcp-live` | 12:21 核验过 `1.3.1` 及 `dependency-smoke`。12:30 运行观测回到 `1.3.0`，修订为 `runtime-rollback` | 重开 `mcp-live` 原案一次。核对回退原因和当前修订。恢复公告明确列出的修复版本后，提供新版本回读和独立业务检查 |
| `owner-mcp-secondary` | 只有 12:00 的运行观测，版本 `1.3.0`，12:05 进入报告 | 先确认 `mcp-secondary` 当前版本。若仍受影响，安排升级到 `1.3.1` 并独立核验。保留该部署自己的证据时点 |
| `owner-mcp-unknown` | 12:00 记录了 `runtime-v1`，未解析出实际版本 | 保留 `mcp-unknown` 在分母内，补交与该修订匹配的运行版本和观测时间。此时无法判断是否受影响 |

重复导入相同报告、逆序导入或查看历史不会生成新的重开提醒。第二次独立验证修复成功后，若有新观测再次证明复发，沿用同一案件并生成下一轮提醒。演练只展示操作建议，不会自动升级依赖、变更客户系统、发外部工单或执行关单。

## 数据边界

[公告投影](../../go/internal/enterprise/workbench/advisory.go) 使用当前案件的生命周期和原始 Go 报告。报告中的部署绑定、组件身份、证据时间及来源状态必须一致，才可将版本和处置建议交给对应团队。

- 公告身份由租户、地域、环境、连接器、组件类型、发布方、产品、依赖来源和公告 ID 共同确定。相同产品名或公告编号可能出现在多个独立范围中。
- 每行按部署、依赖槽位及绑定区分。一个部署更换绑定时，新绑定不会继承原绑定的修复结论、责任人或提醒。没有可绑定公告 ID 的案件仍留在风险清单。
- `at` 是报告截止时间，`known_at` 是取证截止时间，`observed_at` 是部署运行观测时间，`vendor_at` 是公告观测时间。更新一个部署不会刷新其他部署的观测时间。
- `releases` 只展示厂商明确列出的状态。版本精确匹配，没有版本大小推断。公告撤回、同一观测时点的声明冲突或来源不匹配时，暂停推荐修复版本，转交供应商补证。
- `deployments[]` 包含 `case_id`、`owner`、`decision`、`missing`、`action`、`action_zh`、`action_en`、报告引用和经核对的版本。重开时另提供稳定的 `alert_id`，由当前案件 ID 和复发轮次构成。它是去重键，不能证明外部通知已送达。
- `affected` 包括重开和复核失败的案件。`ready` 只计独立复核建议关单的案件。仅显示已修复版本或不受影响的观测可继续监测。公告本身无法证明 Agent 已使用该组件或引发了业务损害。

在仓库 `go/` 下可离线复现[投影与反例测试](../../go/internal/enterprise/workbench/advisory_test.go)。

```sh
go test -count=1 -v -run '^TestAdvisory' ./internal/enterprise/workbench
go test -count=3 -shuffle=on -run '^TestAdvisory' ./internal/enterprise/workbench
```

## English workflow

Start with an empty synthetic workspace and import the three linked reports in order. Select `DEMO-MCP-01` for the MCP service `catalog-mcp`, published by `cirrus` from `registry-b`. Confirm three scoped bindings, two affected deployments and one missing version. After the upgrade review only `mcp-live` qualifies for a closure recommendation. After rollback the original case reopens once. The final totals are two confirmed risks, including one recurrence, and one pending deployment.

- **owner-mcp-live** should investigate the rollback to `1.3.0` at `runtime-rollback`. The 12:21 review passed on `1.3.1`. Request a new independent runtime readback and `dependency-smoke` results for the next release.
- **owner-mcp-secondary** should confirm the current version before scheduling remediation. The last runtime observation was at 12:00 UTC. If `1.3.0` is still active, move to the vendor-confirmed fix `1.3.1` and verify it independently.
- **owner-mcp-unknown** should obtain the resolved version and observation time for `runtime-v1`. The deployment remains in scope while evidence is incomplete.

Use the report links and event times to verify each handoff. The workbench keeps publishers, origins, scopes, dependency slots and bindings distinct. It suppresses patch recommendations for withdrawn or conflicting notices. A new recurrence receives a new alert key only after another verified repair. The offline tests cover duplicates, out-of-order arrival, two separate recurrences, mixed publishers, changed bindings and missing evidence.
