# 分页目录同步 · Paged directory updates

管理员可以在本机先查看人和组的变化，独立核准后再让工作台读取新目录。假设一位操作员被停用，但管理员组的最后一页尚未到达。此时既不能断定全部管理员离职，也不能提前授予新权限。当前有效目录继续按原有到期时间执行。补齐整批并发布后，工作台在下一次受保护操作时核对新目录。

An operator can preview a batch and independently approve it before switching the workbench directory. If a deactivation arrives without the last page of administrators, no grants are inferred from the partial data. The prior directory remains subject to its original expiry. Once the complete batch is published, the next protected operation checks it.

**边界 · Scope**
只用合成材料和本机临时签发方验证。命令读取本地导出文件，只在指定私有目录写入本地快照和变更回执。没有外部连接、远程目录写入、生产账号开通、实时通知或新监听端口。上游身份认证、导出的一致性保证、交付授权和现场停用时限需要客户另行核准与验证。

Only synthetic exports and temporary local test issuers have been exercised. The command reads files and writes a local projection and receipts. It has no service connector, remote writer, live provisioning, push notification or listener. Authenticate and authorize the exporter separately. Snapshot consistency and deactivation latency remain field gates.

## 本机演练 · Local exercise

从 `go/` 运行以下 PowerShell 示例。选择新的子目录。演练会生成一小时有效的初始快照、预期清单、四个乱序页和一份重复页。地址使用 `.invalid`。示例不会启动工作台。
Run from `go/` in PowerShell using a new child directory. The example creates an hour-long baseline, a manifest, four out-of-order pages and one duplicate. The issuer uses `.invalid`. No workbench starts.

```powershell
$demo = go run ./cmd/directory-sync --example scim-demo | ConvertFrom-Json
$scopeArgs = @('--identity','scim-demo/identity.json','--tenant','example-enterprise',
               '--region','eu-demo','--environment','prod-sim')
$base = go run ./cmd/directory-sync @scopeArgs --status | ConvertFrom-Json
$batchArgs = @('--manifest','scim-demo/manifest.json','--pages','scim-demo/pages',
               '--expected-manifest',$demo.manifest_digest)
$plan = go run ./cmd/directory-sync @scopeArgs @batchArgs | ConvertFrom-Json
$plan.publication.changes
```

第一代目录保持不变。应看到操作员从 `active` 变成 `inactive`，以及一条 `mapped` 到 `absent` 的直接成员变化。管理员不受影响。仅在核准本批两个变化后运行下面的演练命令。
Generation 1 stays active. Expect one `active` to `inactive` user transition and one `mapped` to `absent` direct membership. The administrator is unchanged. Review these two changes before running the next synthetic step.

```powershell
$approvalArgs = @('--publish','--expected-changes',$plan.change_digest)
go run ./cmd/directory-sync @scopeArgs @batchArgs @approvalArgs
go run ./cmd/directory-sync @scopeArgs @batchArgs @approvalArgs
go run ./cmd/directory-sync @scopeArgs --status
go run ./cmd/directory-sync @scopeArgs --since $base.directory_digest
```

第二次发布返回 `already_published`。重启命令后 `--status` 仍显示第二代，`--since` 仅返回一个发布记录。Linux 和 macOS 使用相同参数，可用以下方式构建并生成示例。
The second publish returns `already_published`. A fresh status process still sees generation 2 and the original cursor yields one receipt. The same flags work on Linux and macOS.

```sh
go build -mod=readonly -o ./directory-sync ./cmd/directory-sync
./directory-sync --example scim-demo
./directory-sync --identity scim-demo/identity.json --tenant example-enterprise \
  --region eu-demo --environment prod-sim --status
```

## 接入约定 · Input contract

使用[完整目录](identity.md)或[受信代理目录](broker-identity.md)作为起点。配置、已有快照、清单审批和回执库由本机受信人员控制，分页收件目录只放本批本地普通 JSON 文件。不要让投递方改写其他文件。禁止网络盘、符号链接和并发手工替换。使用受保护的本机目录和访问控制，不向命令传入访问令牌。

Start with a [full snapshot](identity.md) or [broker projection](broker-identity.md). Restrict configuration, current snapshot, manifest approval and receipt storage to trusted local operators. Use a separate inbox with regular JSON files for just one batch. Prevent its supplier from modifying the other inputs. Use local disks and private ACLs. Avoid links, shared mounts and competing manual writers. No credentials are accepted.

| 材料 · Input | 核对内容 · Checks |
| --- | --- |
| `--identity` 与范围 · scope | 独立核对租户、区域、环境、发行方、客户租户和客户端。配置和当前目录摘要取自 `--status`。Match tenant, region, environment, issuer, tenant claim and audience. Get canonical configuration and baseline digests from status. |
| `catchclaw.directory-manifest/v1` | 管理员独立固定清单原始字节的 `sha256:` 摘要。两类总数、各组直接成员数、页位置与原始字节摘要都需列明。Pin the exact manifest bytes independently. Require both totals, member counts by group, positions and raw page digests. |
| `catchclaw.directory-page/v1` | 每页重复相同的批次、范围、提供方、基线、代次和起止时间。按 `kind` 选择 `users` 或 `groups`。Each page repeats the complete export version. Its `list` is one typed SCIM ListResponse projection. |
| `withdrawn_users` 和 `withdrawn_groups` | 逐个声明已配置或上版出现而本版缺失的固定 ID。不得多列或少列。Explicitly enumerate exactly the configured or previously observed IDs absent from the new batch. |
| `--expected-changes` | 审批绑定清单、配置、旧版、新版与排序后的变化。仅凭摘要无法证明批准人身份。Bind the approved preview to the manifest, mapping, baseline, result and sorted changes. A digest does not authenticate the approver. |

SCIM 分页本身无法保证跨页读取一致。导出端必须从同一个已确认版本生成全部页面和清单。每类从 1 开始，无缺口、重叠或矛盾。空集合也需单独的零结果页。按固定 ID 核对直接用户成员，不使用显示名、邮箱、嵌套组或在线 PATCH。[RFC 7644 §3.4.2.4](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.4.2.4) · [RFC 7643 §3.1](https://www.rfc-editor.org/rfc/rfc7643.html#section-3.1) · [§4.2](https://www.rfc-editor.org/rfc/rfc7643.html#section-4.2)

SCIM pagination alone does not establish a consistent snapshot. Require a single confirmed source version for all pages and the manifest. Each resource type starts at 1 without gaps or overlap. An empty list still needs one explicit zero-result page. Only stable user IDs and direct memberships are projected. The version envelope, manifest, withdrawals and approvals are local conventions. See [SCIM pagination](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.4.2.4) and [group membership](https://www.rfc-editor.org/rfc/rfc7643.html#section-4.2).

## 游标与恢复 · Cursor and recovery

每批代次必须为上版加一。时点为 UTC，不能早于当前目录或晚于本机。有效期最多 24 小时。过期旧版仅用于修复比较。代理退出时间逐身份不可下降。目录映射本身不授予权限，工作台仍核对当前本地策略。
Each new generation increments by one. UTC snapshot time cannot regress or lie in the future. Validity is bounded to 24 hours. An expired baseline is usable only for comparing a repair. Per-identity broker logout cutoffs cannot decrease. Directory eligibility still requires current local authorization.

发布会先把变更回执记入同目录的 `.catchclaw-directory-sync.db`，再复查清单、配置和基线，在同一目录切换完整快照。工作台只认当前完整目录。若中断，先运行 `--status`。仍为旧摘要时可重试原批准批次，新摘要已生效时核对回执即可。设备断电与文件系统持久性须在实际环境验证。
Publication reserves a receipt in the sibling `.catchclaw-directory-sync.db`, rechecks the manifest, configuration and baseline, then replaces the full snapshot in its own directory. The live snapshot is the sole commit point. After interruption check status first. Retry the identical approved batch if the old digest is active. If the new digest is active, verify its receipt. Power-loss durability depends on the target filesystem and needs field testing.

`--since` 从当前摘要回溯到上次确认摘要，按代次正序返回。以 `change_digest` 去重，成功处理整批后再保存 `directory_digest`。标识是配置范围内的摘要，仍要保护。每批最多 256 个不同页面、512 份投递、8 MiB 页字节、4096 名用户、512 个组和 12000 个变化。每页和结果快照各限 1 MiB。历史读取最多 256 批、8 MiB 回执。
Resume with the last acknowledged directory digest. Deduplicate by `change_digest` and save `directory_digest` only after processing the ordered records. Protect even pseudonymous references. Limits are 256 distinct pages, 512 deliveries, 8 MiB total input pages, 4096 users, 512 groups and 12000 changes. Pages and the final projection are individually limited to 1 MiB. History reads cover up to 256 batches and 8 MiB of receipts.

回退时停止分页发布端，改用已核准且代次更高、范围相同的原格式完整快照，保留代理退出时间。切勿把旧目录复制回去。无连续历史、审批缺失、快照或回执损坏时停止处理并独立核对全量，不根据遗漏推断授予或撤销。
To revert the ingestion method, stop the publisher and supply an approved newer full projection in the same scope with all broker cutoffs preserved. Never restore an older generation as current. A history gap, unapproved change, damaged snapshot or receipt requires independent full reconciliation. Never infer permissions from missing history.

## 验收复测 · Reproduce the checks

从 `go/` 执行。角色映射、发布顺序、重启和回执检查都使用临时私有文件。工作台用本机 TLS 测试签发方复验旧会话与重新登录。
Run from `go/`. Mapping, publication, restart and receipt tests use private temporary files. Workbench checks use a loopback TLS fixture for existing sessions and fresh login.

```sh
go test -count=3 -shuffle=on -cover ./internal/enterprise/identity ./cmd/directory-sync
go test -count=3 -shuffle=on -run '^Test(DirectorySync|Broker|Identity|Tenant|Recovery|Restore|AuditExport)' ./internal/enterprise/workbench
go vet ./internal/enterprise/identity ./cmd/directory-sync ./internal/enterprise/workbench
```

本机 Go 1.27.5 三轮通过，身份包覆盖率 90.1%，命令入口 87.3%。26 类异常批次均未改变旧快照。单批四个并发发布者仅一次切换生效。跨版本恢复需要另行设置[旧版源码目录](tenant-recovery.md)。
Three local Go 1.27.5 runs passed with 90.1% statement coverage in identity and 87.3% in the CLI package. The prior snapshot survived 26 invalid batch cases. Four concurrent publishers produced one transition. The cross-version test requires the [pinned historical Go tree](tenant-recovery.md).
