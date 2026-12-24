# 限时例外与独立事件 · Time-limited exceptions and incident follow-up

[W14](delivery.md#w14) · [K-G14](capabilities.md#group-g) · [Go evaluator](../../go/internal/enterprise/exceptions/evaluate.go) · [Workbench adapter](../../go/internal/enterprise/workbench/exceptions.go)

## 使用范围

工作台只核对本机合成演练中的申请、审批权限、批准回执、补偿控制和历史事件。导入材料不签发批准，不控制业务，不改变原风险、复核建议或修复统计，也不会关闭任何事件。来源和身份是样例中相互独立的声明。同一个输入文件无法证明真实用户身份、授权或现场控制的有效性。

选择已有的确认风险，例如加载合成报告后的 `support-mcp`。核对以下三类限时例外。

| 类型 | 需要核对的依据 |
| --- | --- |
| `accepted_until` 风险接受 | 独立批准、范围、期限及补偿措施有效的独立证据 |
| `mitigated` 临时缓解 | 当前临时控制的独立观测记录，原风险持续可见 |
| `false_positive` 误报申请 | 独立来源明确否定原结论的反证，普通控制生效记录不足以说明误报 |

没有转派时，原登记责任人负责受理。发生转派后，只有本轮已签收的受理人才符合条件。启用本机访问策略时，已签收的受理人还要保有当前操作权限。申请人与受理人须一致，审批人须与申请人、受理人和案件责任人分离。控制观测人还要独立于审批人。

显式签收还会绑定本机策略修订。正常重写策略后，同名账号重新启用或凭据替换都需要新的批准记录。工作台仅把账号名、角色、有效期和策略文件修改时间的摘要写入申请范围，不保存令牌或凭据摘要。由于当前策略没有不可变的企业人员编号，其他账号的策略修改也可能触发复审。若外部工具同时保留文件修改时间和原账号属性，工作台无法可靠识别这种离线替换。

`review_at` 取申请、审批权限和控制证据中最早的截止时间。每次读取和重启后都会按当前时钟重新判断。到达截止时间即恢复核查。人员离职、撤权、身份变化、审批缺失、控制失败、案件换轮或证据变化同样不能沿用之前的例外。`review_due` 表示已有记录需要复审。未登记例外时 `state` 为 `none`。

演练首次导入时会建立一条单独的开放事件。后续导出即使不再包含这条记录，`incidents[]` 仍会保留其引用、责任人、证据和发生时间。原风险修复后，应在独立事件流程中继续处置已发生的影响。本机演练只接受开放事件，无法导入关单指令。

## Workbench interface

The interactive workbench exposes four local routes. The existing session, origin and scope checks apply. Read access permits viewing the projected result and queue. Only an operator or administrator may retrieve an example or import an export.

| Method and path | Result |
| --- | --- |
| `GET /api/cases/{id}/exception` | Current exception review, earlier revisions and all independent incident references for this case |
| `GET /api/cases/{id}/exception/example/{scenario}` | One synthetic input bound to this case, assignment, evidence and current version. Retrieving an example has no side effects. |
| `POST /api/cases/{id}/exception` | One JSON input. A successful response means the evidence was recorded. Inspect `active`, `state` and `reason_code` to determine whether it applies. |
| `GET /api/exceptions` | Current reports for all registered cases with exceptions, including expired and blocked records. Reviews due appear first, then the earliest deadline. |

Examples named `accepted`, `mitigated` and `false-positive` exercise the three dispositions. The counterexamples `expired`, `departed`, `revoked`, `failed-control`, `expired-control`, `self-approval`, `missing-control` and `missing-approval` exercise review and rejection. Each export is a synthetic fixture. Its local source identifiers cannot establish production identity or provenance.

A useful exercise is to load the synthetic workspace and import `accepted` for a confirmed case. Check that the risk and incident remain visible. Import `revoked` to return the exception to review, then `mitigated` to check fresh, independently observed evidence. The prior decision remains in `history`. The incident stays open across all revisions. A subsequent repair or recurrence changes the original evidence or round and invalidates the earlier binding.

## Input and replay contract

The adapter takes a single UTF-8 `catchclaw.exception-input/v1` document in `synthetic` mode, bounded to 16 KiB. The workbench never executes input or retains the uploaded body. Its journal keeps only validated typed fields, input digest, case reference, import time, report count and the existing audit metadata. Use opaque test references. Do not include contact information, credentials, production identifiers or copied customer records.

| Field | Validation |
| --- | --- |
| `subject` | The workbench reconstructs the case ID, tenant, region, environment, connector, round, owner, assignee, assignment generation and a digest of all supporting report digests. Reordering files or loading an unrelated case does not alter the binding. |
| `request` | Binds the requester, kind, evidence of the basis, control reference, request time and expiry. `RequestDigest` covers the entire subject and request. |
| `authority` | Synthetic identity registry. Checks the requester, approver, permission, grant, revision, latest observation and validity period. Departed, revoked or changed identities must be reviewed again. |
| `approval` | Separate decision register. A positive decision must follow the request and cover its exact digest. The grant must already be valid and the registration must still match. The importer cannot act as the approval source. |
| `control` | Independent evidence for exactly this subject and control. An observation predating the request cannot justify the disposition. A failed, absent, unrelated or expired control prevents active status. |
| `incident` | Optional immutable reference from a separate incident register. Only `open` is accepted. A later update cannot erase it by omission or change its evidence under the same ID. |
| `at`, `known_at`, `version` | Effective and knowledge times in UTC. Knowledge cannot precede observation or exceed the server import time. Updates must advance knowledge and supply the current version. |

A syntactically valid but incomplete export can produce `needs_review` or `blocked`. A foreign case, stale revision or changed immutable reference cannot replace the current record. An exact retry of the latest export is idempotent. Replaying an old grant after revocation or an earlier control observation after failure is rejected. A new independent check can establish control recovery without resolving past incidents.

For an acknowledged handoff under local access control, `subject.assignee_revision` binds the assignee's name, role, expiry and policy file modification time. A normal policy rewrite requires fresh evidence, including when a previously revoked name returns or its credential changes. The workbench checks the importer and assignee against the same policy at publication. Neither a token nor a credential digest is copied into exception history. The local policy lacks immutable directory identities. Unrelated policy edits can conservatively require another review. Replacing the policy while preserving both the file timestamp and the account attributes can escape detection.

The per-case ledger retains up to 64 imports and rejects further additions at the bound. This limit is for the local exercise. The workbench records each revision in its existing transaction. Recovery validates the case against the report set and assignment at each historical import, then re-evaluates the current evidence and clock. Read-time expiry is a projection. It does not send notifications or run an external scheduler.

## Reproduce

```sh
go -C go test -count=1 -v ./internal/enterprise/exceptions
go -C go test -count=1 -run '^TestException' ./internal/enterprise/workbench
go -C go vet ./internal/enterprise/exceptions ./internal/enterprise/workbench
```

The [domain tests](../../go/internal/enterprise/exceptions/evaluate_test.go) freeze time just before each deadline, exactly at it and just after. The [ledger tests](../../go/internal/enterprise/exceptions/ledger_test.go) verify repeated, superseded and conflicting records, independent control restoration and incident retention. The [workbench tests](../../go/internal/enterprise/workbench/exceptions_test.go) exercise real HTTP handlers, concurrent imports, access changes during upload, failed commits and persistent recovery.
