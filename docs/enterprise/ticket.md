# 工单对账 · Ticket reconciliation

一张工单显示完成，负责三个部署的人仍可能需要做三件不同的事。打开交互工作台的 **工单对账**（`#ticket`），先看外部状态，再看每个部署的运行版本与修复依据，最后查看可独立核对的业务回执。默认样例中，`mcp-live` 已验证升级到 `1.3.1`，`mcp-secondary` 仍受影响，`mcp-unknown` 需要补运行版本。三行各自保留负责人和下一步建议。

This is a local, read-only exercise with synthetic data. A ticket marked done can cover a verified repair, an affected deployment and an unknown version at the same time. Run the isolated example to explore these outcomes. Choose **Check current cases** to compare only the selected ticket with the reports already in the workspace. **Use ticket JSON** accepts the short exchange. **CLI replay bundle** includes the isolated example's original sources, never workspace contents.

## 离线复现

从 `go/` 目录运行。以下命令用支持原样重定向标准输出的终端保存 UTF-8 输入。也可以直接使用页面下载的 `ticket-bundle.json`。

```sh
go run ./cmd/catchclaw-workbench --analyze ticket > ticket-bundle.json
go run ./cmd/catchclaw-workbench --analyze ticket --input ticket-bundle.json
go test -count=1 ./internal/enterprise/ticket
go test -count=1 -run '^TestTicket' ./internal/enterprise/workbench
```

CLI 首条命令导出完整合成输入 `catchclaw.ticket-bundle/v1`。第二条命令重建一个独立、空白的快照，使用原报告导入器和案件生命周期计算器，输出 `catchclaw.ticket-reconciliation/v1`。完整包包含 `exchange` 及原生 `reports`，配对演练还提供 `assets`、`delegation`、`impact` 三份原料。三份须同时有效。最大 8 MiB、32 份报告，重复原件按规范化内容去重。更换证据应重新计算，不能上传结论。

Default JSON fields to check are `external.state = done` and `summary = {"bindings":3,"verified":1,"affected":1,"pending":1,"reopened":0}`. The optional `business` field is absent when a verified mapping is unavailable. Absence means unknown. It cannot prove zero impact. The isolated HTTP and CLI results are compared byte for byte in the tests.

## 选择演练

| 页面片段 | 外部工单 | 逐案判定与验收点 |
| --- | --- | --- |
| `#ticket/default` | `done` | 同一工单下分别为 `verified`、`affected`、`pending` |
| `#ticket/rollback` | `done` | `mcp-live` 回退到 `1.3.0`，原案 ID 不变，第二轮 `reopened`，历史复核保留 |
| `#ticket/paired` | `done` | 两个已重开的原案精确配对同一批调用。合计 2 笔调用、2 笔业务完成及 1 笔交付 |
| `#ticket/duplicate` | `done` | 两次重复送达，仅计两次独立变更，保留各自首次送达时点 |
| `#ticket/late` | `reopened` | 先收到重开通知，再收到较早生效的完成通知。仍采用后生效的重开事实 |
| `#ticket/missing`、`#ticket/missing-readback` | `unconfirmed` | 缺历史页或独立回读，保留可独立核实的部署事实 |
| `#ticket/conflict` | `conflict` | 同一事件 ID 内容矛盾，拒绝采信该工单结论 |
| `#ticket/moved`、`#ticket/stale-plan` | `blocked` | 项目变化或计划过时，停止查阅原案 |
| `#ticket/revoked`、`#ticket/expired` | `blocked` | 撤权已获知或有效期结束，不返回绑定、部署或业务数据 |

独立演练与当前案件核对均不创建案件、不登记已读、不接单、不入库、不更改复核结论。要在当前工作区看到部署随证据变化，请在空白合成工作区通过公告页面依次加载发现、修复、回退材料，每次回到 `#ticket/default` 点击“核对当前原案”。三步的已验证数量依次为 0、1、0，重开数量为 0、0、1。加载公告是用户另行选择的写操作。

另用一个空白工作区显式加载首页的共享 MCP 演练，进入 `#ticket/paired` 核对当前原案。两案各有两笔调用，共享操作只计一次。撤回一个原案的授权后只保留另一案的明细。全部撤回或持久工作区重启后，临时关联消失，`business` 留空。重新打开页面默认回到独立演练，需再次选择核对当前原案。当前工作区缺少原案时会提示待补证，演练结果不会填入空白原案。

## 对账约束

- **边界**　只在交互模式提供 `GET /api/tickets/example/{scenario}`、`GET /api/tickets/template/{scenario}` 与 `POST /api/tickets/current`，均需要 `original` 权限，本地角色为 operator、reviewer、admin。受保护的工作区必须精确匹配合成租户、区域和环境。对已指派给其他人的任一目标，operator 不能提取整组案件。查看角色与固定报告服务不开放该入口。提交期间工作区版本变化需刷新重试。
- **材料**　模板名加 `bundle-` 可下载独立 CLI 包。网页提交仅接受 `catchclaw.ticket-exchange/v1` 短材料，最大 256 KiB，最多 16 个绑定、256 条通知、16 页及 256 条状态变更。严格检查单个 UTF-8 JSON 文档、字段名、时间、重复键和引用格式。结构不合格拒绝受理，缺失可选证据单独标记。没有网址、文件路径、凭据、工单正文、附件或用户评论字段。
- **授权**　固定的本机合成策略控制 `example-enterprise / eu-demo / prod-sim`、站点 `demo-eu`、项目 `10001`。工单 `7001` 对应计划 `mcp-rollout` 第 3 版，允许第 1 轮的三个供应链原案。`7002` 对应 `mcp-followup` 第 3 版，允许第 2 轮的两个原案。查阅窗口分别为 2026-12-20 UTC [12:06, 13:00)、[12:31, 13:00)。每次提交都独立验证，不把一次提交的撤权或修订当作跨请求的权威记录。材料只能收紧本机允许范围。
- **精确绑定**　计划摘要覆盖逐案列表、部署、连接器、绑定、责任人、轮次、变更、期望修订、版本和业务检查。原案键还覆盖路由或完整依赖来源、公告与槽位。审批引用、页面显示名、交接备注均不能单独建立绑定。授权、事件及独立回读必须匹配稳定的站点、项目、工单 ID 与计划摘要。未授权的变更计划或其他租户不会触发任意原案查找。
- **时间**　演练默认 `at` 为 12:42，`known_at` 为 12:55。通知使用生效时间与送达时间，历史及回读使用观测时间与获知时间。两个截止点都必须在查阅授权内。只有截止点内可见的证据参与推断。历史页从 0 连续覆盖到总数，先后状态一致，每次变更的生效时间严格递增。独立回读与历史需同一快照，距离 `at` 不超过演练指定的 15 分钟。页面展示对账时点，外部状态仅说明该次回读。
- **状态**　先按 `source + id` 核对事件，再按同一工单的 `change_id` 核对重复投递。历史记录 ID 无排序含义。采用演练专用的状态映射，`10000` 待处理、`10001` 处理中、`10002` 完成、`10003` 重开。完成需要解决结果 `20001`，重开必须清除解决结果。最新状态要与最后一次变更的通知、历史、回读一致。较早变更允许只有完整历史记录。状态无法确定时，已授权范围内的原案事实仍可独立复核。
- **修复**　逐部署采用当前原始报告和案件生命周期。验证通过需要正确轮次、同一变更、预期版本与实效修订、变更后的独立验证及业务检查。入口要求正反检查均通过。供应链要求对应业务检查通过。失败、回退和冲突优先。`verified` 仅供复核人参考，不产生关单操作。
- **业务**　沿用 [原案业务关联](case-impact.md) 的受权快照、完整案史摘要、修订与时间口径。只展示逐笔匹配的委托、操作、调用、业务回执和传输结果。按部署、主体、任务、操作、调用和 finding 去重。业务完成和交付数量仅说明实际发生的结果，需要另看委托判定及证据缺口，不能直接推断业务损失或漏洞因果。

状态生效、通知送达、历史获知、独立回读取得与获知分别保留。`confirmed_at` 取最新变更首次送达、历史获知、回读获知三者的最晚时点。补发旧通知不会改变核实时间。任一必要证据晚于获知截止时点，均不产生核实时间。

网页和离线报告使用同一组调用标识去重。`decision` 保留原委托判定，`pending_evidence` 另外标记业务结果或传输缺证。同一笔越权调用缺少业务回执时，异常和待核各加一，去重调用仍为一笔。

## 规范依据与未验证边界

CloudEvents 在 1.0.2 发布规范中使用 `specversion="1.0"` 并按 `source` 和 `id` 标识事件。本地只实现结构化 JSON 的受限子集，`received_at` 在事件之外保存。[稳定发布](https://github.com/cloudevents/spec/releases/tag/ce@v1.0.2) · [事件属性](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/spec.md#required-attributes) · [JSON 格式](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/formats/json-format.md)

Jira Cloud 的 Webhook 在重试时可保留站点内唯一的通知标识。按工单键查询可能命中过去的键，变更历史接口按时间分页。重开时还需检查解决结果是否清空。[Webhook 重试说明](https://developer.atlassian.com/cloud/jira/platform/webhooks/) · [Issues REST v3](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/) · [重开与解决结果](https://support.atlassian.com/jira/kb/clear-the-resolution-field-when-an-issue-is-reopened-in-jira-cloud/)

以上资料仅用于设计合成契约。这里没有 Jira 原生适配器、真实身份或签名校验、工单收发、自动批准、网络请求或外部写入。输入中的来源与独立性为演练声明，内容摘要只检查绑定和一致性。生产使用还需要客户授权、可验证的导出来源和覆盖证明、租户专属状态映射、持续撤权及交付保障。此练习不代表真实客户试点或跨系统协作阶段通过。
