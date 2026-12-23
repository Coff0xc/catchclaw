# CRM 风险单离线演示

使用与二进制同版本的示例和 Schema。将发行包解压到一个新的版本目录，按组织批准的渠道核对发行包的 SHA-256 校验值，并保留上一份已验证安装。示例数据是合成数据。命令在本地读取文件，按独立导入策略校验租户和区域，使用支持硬链接的本地目录。

在 `examples/enterprise/crm` 下新建 `out` 目录。将 `catchclaw` 指向本地已验证的二进制，然后按顺序运行。

~~~sh
catchclaw risk import --policy import-policy.json --source directory --region eu-demo --input directory.json
catchclaw risk import --policy import-policy.json --source approved-tasks --region eu-demo --input tasks.json
catchclaw risk import --policy import-policy.json --source effective-permissions --region eu-demo --input permissions.json
catchclaw risk assess --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --at 2026-12-20T10:03:00Z --record
catchclaw risk show --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --lang zh-Hans
~~~

预期显示一张未关闭的风险单，负责人为 `team:crm-connectors`，有两个受影响部署和一个应保护依赖。支持和分析 Agent 的更新权限超出批准用途，售后 Agent 的审批写入保留为正常依赖。将 `--lang` 改成 `en` 可查看英文摘要，省略该参数可查看同一份机器记录。

再次执行相同的评估命令可复核幂等性。一个成功发布的事件段包含本次更新的全部事件。未发布的临时文件会被忽略，已发布事件可恢复台账。断流或范围缩小会保留原风险单和证据引用，并提示补证。发布后的事件段出现损坏时，命令会报错并保留日志。

可使用 [风险单](../../../schemas/risk-case-v1.schema.json)、[案件事件](../../../schemas/case-event-v1.schema.json)和[台账](../../../schemas/case-ledger-v1.schema.json)的版本化格式做离线复核。英文说明包含完整的导入与恢复边界。[English guide](README.md)

## 预演修复

记录评估后，从机器视图取得案件 ID，再生成修复草稿。

~~~sh
case_id=$(catchclaw risk show --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared | jq -er '.cases[0].case_id')
catchclaw risk plan --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --at 2026-12-20T10:03:00Z --case "$case_id" --template binding-template.json
~~~

[变更计划](../../../schemas/change-plan-v1.schema.json)比较两种方案下的预期、现状和预演结果。全局收紧会阻断售后获批更新。按任务拆分只修改客服和分析的绑定引用，三个部署的九项模拟检查均满足业务预期。

示例模板描述合成环境中的直接授权和已存在的只读绑定。草稿绑定案件、观测来源、生效权限修订和目标版本。输入变化或评审期限届满时重新规划。`ready_for_review` 表示预演结果可供评审，实际批准、执行和生效复核分别需要对应证据。

## 关联审批、工具调用和 CRM 业务结果

导入目录、任务授权和生效权限后，再导入三个独立的合成来源。

~~~sh
catchclaw risk import --policy import-policy.json --region eu-demo --source tool-calls --input tool-calls.json
catchclaw risk import --policy import-policy.json --region eu-demo --source approvals --input approvals.json
catchclaw risk import --policy import-policy.json --region eu-demo --source business-outcomes --input business-outcomes.json
catchclaw risk correlate --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --at 2026-12-20T10:15:00Z
~~~

[关联报告](../../../schemas/activity-correlation-v1.schema.json)分别展示查询时点的审批配置、审批是否匹配且有效、批准与调用的先后，以及业务账本记录的结果。样例比较先批后写、先写后批、批准对象不匹配、调用缺少关联键、获批调用缺少账本记录。第六项保留了有账本写入但缺少工具轨迹的案例，并显示轨迹来源经过采样。`no_effect` 来自匹配账本的明确记录。

工具文件采用 [OpenTelemetry `execute_tool` span](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/execute-tool.md) 的字段投影，`observed_at` 表示调用开始时间。Trace ID 和 Span ID 用于去重，应用生成的 `correlation_id` 用于跨来源匹配。审批、工具和账本需要对应同一部署、主体、任务、资源、对象和操作。使用不透明的引用标识，导入契约仅接受列出的字段。报告保留独立来源的证据引用和关联缺口。

## 独立复核、关单与重开

在新工作目录中导入初始目录、授权与权限，用 `2026-12-20T10:03:00Z` 记录案件和 r17 修复方案。然后用[完整演示命令](README.md#verify-close-and-reopen-the-case)导入 `verification/` 下的 r18 独立回读与用例结果。

首次复核缺少业务账本，案件进入 `pending_verification`。[复核记录](../../../schemas/verification-record-v1.schema.json)在三个部署的生效版本匹配、十二项正反用例全部通过后给出 `ready_to_close`。用例覆盖合法读取、越权写入、售后获批写入及缺审批、过期、事后批准、错误对象。操作员策略配置的独立复核人可以通过 `--close` 关单。

导入 r19 新权限偏差后，用 `risk assess --record` 重开同一案件。`risk show --history CASE_ID` 可读取第一轮完整复核记录、来源引用和第二轮重开事件。演示中的变更、回读和业务结果均来自授权合成导出。
