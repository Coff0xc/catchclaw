# 外部共享与未批准 AI 服务使用核对

[Issue #109](https://github.com/Coff0xc/catchclaw/issues/109) · [合成演练输入](../../go/internal/enterprise/sharing/sample.json) · [输入及报告类型](../../go/internal/enterprise/sharing/sharing.go) · [资产目录](asset-catalog.md)

一次核对对应一个共享对象、一个用户或服务身份、一个目标 AI 服务和一笔操作。可以分别回答四个问题。谁有机会看到这个对象？租户确实记录了谁的使用？独立出口是否证实了传输？传输的内容是否具备独立分类依据？

此版本只处理合成导出，不接收企业凭据，不请求外部系统，不发起探测，不修改共享权限。结果用于定位下一条应核对的材料。生产环境还需独立授权、可靠身份映射和来源真实性验证。

## 从共享对象查到独立回执

工作台打开「外部共享」，加载样例。按「未批准使用」筛选，打开 R-03。租户记录了使用，出口却阻止了传输。再看 R-04 和 R-06。两者均有传输证据，只有前者有独立分类。R-01 有外部受众，缺审计时保持使用人为空。可以下载输入模板，在本机导入同一契约的合成材料。

In **External sharing**, load the sample. Filter by **Unapproved use** and open R-03. The service was used, while the transfer was blocked. Compare R-04 and R-06. Two transfers were observed and only one has independent classification. Check R-01 for an audience violation without an attributed visitor. Open each row to see which owner needs to act and the individual source records.

## 复现八组演练

在仓库根目录执行以下命令。

```sh
cd go
go run ./cmd/catchclaw-workbench --analyze sharing --input internal/enterprise/sharing/sample.json
go test -count=1 -v -run TestSampleIndependentEvidence ./internal/enterprise/sharing
go test -count=1 -cover ./internal/enterprise/sharing
go vet ./internal/enterprise/sharing
```

Go 调用入口为 `sharing.Evaluate(sharing.Sample())`，返回 `(sharing.Report, error)`。可将内嵌样例替换为同一契约的合成 JSON。

| 编号 | 可确认的事实 | 结论与后续动作 |
|---|---|---|
| R-01 | 助手面向外部开放，授权受众只允许内部。无租户使用记录。 | 共享越界。收紧配置，再取配置与审计。不能据此归因访问者。 |
| R-02 | 合作方知识库允许外部访问，租户记录了使用。 | 缺出口回执，传输待核。 |
| R-03 | 受管用户使用未批准的外部写作服务，出口明确阻止传输。 | 已确认未批准使用。应迁移工作流，不能推断内容已外发。 |
| R-04 | 服务身份访问财务知识源，出口确认传输，独立分类指向同一受限内容。 | 敏感内容传输。请数据负责人限制后续外发并核实留存。 |
| R-05 | 尝试访问未批准服务被租户明确拒绝。 | 拒绝记录符合本次控制，未计为实际使用。 |
| R-06 | 外部翻译服务收到传输回执，缺独立内容分类。 | 保留传输事实，补分类记录。 |
| R-07 | 已批准服务有使用记录，出口明确阻止传输。 | 本次控制符合预期，保留凭据。 |
| R-08 | 旧知识源缺少责任归属。 | 挂起归因，先由目录负责人补齐归属。 |

八组中 3 组命中风险、3 组待核、2 组符合预期。2 组配置外部可达，5 组已观察到使用，1 组使用未批准服务，2 组证实传输，1 组有独立分类。后五个计数允许重叠。这里只统计登记的核对对象，不估算企业总体覆盖率。

## 信息如何核对

输入为 `catchclaw.sharing-input/v1`，报告为 `catchclaw.sharing/v1`。根对象要求 `mode=synthetic`、`tenant_id`、`region`、`environment`、`at` 和 `known_at`。每份回执都要重申相同范围及 `data_class=synthetic`。混入其他租户、区域或环境的回执导致整包拒收。

1. `registry` 是同一范围、同一双时点的 [资产目录输入](asset-catalog.md)。评估器重新执行 `catalog.Evaluate`。对象可以是 `assistant`、`knowledge_source` 或 `external_ai_service`。发起方限 `user`、`service_identity`，目标为 `external_ai_service`。三方均需负责人、有效绑定，且入选的登记快照须对相应绑定明确报告 `identity_verified=yes`。
2. `reviews` 给出核对范围。每项含唯一 `id`、`operation_ref`、`authorization_ref`、允许受众 `allowed_audience`、有效窗口和三方登记 ID。三个端点 `asset`、`actor`、`service` 还分别固定 `source_id`、`external_ref`、`binding_id`。授权的最大受众由核对范围提供，和 SaaS 观测分开。样例中两个写作服务显示名相同，只能按精确绑定区分。
3. `sources` 注册每个回执来源的标识、连接器、权威方、角色、窗口与时效上限。同一角色可以在不同操作中复用。同一操作的不同证据角色不能复用来源、连接器或权威方，大小写变体等价。身份登记可以在同一目录中完成。
4. `receipts` 引用 `case_id`、来源、操作、三个端点、`evidence`、有效时点和知悉时点。一个角色对一笔操作最多一份有效声明。重复送达相同记录可幂等重放。重复引用对应不同事实、同一角色有多份不同记录、端点或操作不一致、来源不独立时，相应核对项整项挂起。

| 角色 | 接受的状态 | 需要的额外证据 |
|---|---|---|
| `policy` | `internal` 或 `external` | SaaS 实际配置与 `valid_until`。对照授权受众确定是否越界。 |
| `approval` | `approved` 或 `unapproved` | 服务准入记录与 `valid_until`。未提供审批材料时，准入状态未知。 |
| `audit` | `observed` 或 `denied` | 租户审计，证实使用或拒绝。若要确认内容传输，还要有 `content_ref`。 |
| `transfer` | `confirmed` 或 `blocked` | 独立出口的 `audit_ref` 必须指向同一次实际使用。已传输还需匹配内容引用。 |
| `classification` | `public`、`internal`、`confidential`、`restricted` | 独立数据目录的 `transfer_ref` 和 `content_ref` 必须同时匹配已确认传输。 |

共享设置与文档行为分开取证的设计参考 [Google Workspace Drive 审计事件](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/drive)。区分上传尝试、拦截和真正传输参考 [Microsoft Purview Endpoint DLP 的活动说明](https://learn.microsoft.com/en-gb/purview/endpoint-dlp-learn-about)。上述字段属于本地演练契约，未实现这两个平台的在线连接器。

## 时点、结论和缺证

- `at` 为观察截止时间，`known_at` 为知识截止时间。晚到材料在知识截止时间推进后才参与复算。授权及映射沿用目录的左闭右开窗口。每份回执的事件时点和当前复核时点都必须受权。补录 `revoked_at`、`revocation_known_at` 后可以更新知识截止时间，复核原时点的结论。
- 策略和准入记录需要在审计事件发生前或当时生效，且在复核时仍有效。事后授予的审批不会追认早先操作。传输不得早于审计，分类不得早于传输。迟到、过期、引用不一致的回执无法提升证据级别。缺少分类不会抹掉已独立确认的传输。
- `confirmed_risk` 可由越界共享、实际使用未批准服务、向外部 AI 服务传输机密或受限内容触发。最后一项是本次演练的明确策略。多项命中保存在 `risk_reasons`，主结论优先展示敏感传输，再展示未批准使用和越界共享。
- `needs_evidence` 表示需要补证。无有效绑定、缺少归属、授权撤销或来源冲突时，该项全部证据级别保持 `unknown`。其他缺证列在 `gaps`，已成立的独立风险仍然保留。`expected` 要求本次适用的核对项有证据，不能由缺记录推得。
- `evidence` 给出授权、目录与已接纳回执的短引用，`trail` 列示每份已接纳回执的来源、角色和双时点。审计缺失时不输出访问者身份。报告只附中英文处理建议，不直接执行动作。

输入限制为单个 8 MiB 以内的 UTF-8 JSON，最多 512 项核对、64 个回执来源和 8,192 条回执，内嵌目录另受目录限制。拒绝重复键、未知字段和不符合角色的内容。时间采用 Go 规范化 RFC 3339 表示。仅使用合成的短引用，不要上传个人信息、文件原文、提示词或密钥。测试覆盖 [回执与时点反例](../../go/internal/enterprise/sharing/evidence_test.go)、[迟到撤权与重放](../../go/internal/enterprise/sharing/sharing_test.go) 及 [输入边界](../../go/internal/enterprise/sharing/validate_test.go)。

### English quick reference

Run the commands above to reproduce eight synthetic reviews. The evaluator checks scoped registry bindings and independently sourced sharing configuration, service approval, tenant access, transfer and classification records. Availability alone cannot identify a viewer. A blocked transfer remains distinct from a confirmed one. A content class requires a separate receipt for the same transfer and content reference. Each result includes evidence, knowledge times, gaps and bilingual guidance. No tenant access, live verification or remediation is performed.
