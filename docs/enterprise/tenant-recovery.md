# 两个工作区的隔离与离线恢复 / Isolated workspaces and offline recovery

[操作命令](workbench-recovery.md) · [Identity](identity.md) · [Audit](audit-export.md) · [#202](https://github.com/Coff0xc/catchclaw/issues/202)

本次演练在同一台机器上运行两个独立工作区。每个工作区各有一个本机临时身份服务、一份目录、一份访问策略和一个数据库。两边使用相同的区域、账号名称和部署名称。测试调用实际 HTTP 处理器与本机备份程序。数据、身份和回执全部为合成材料。下列结果没有验证生产多租户托管、跨主机故障切换或真实工单发送。

Two local workspaces use separate temporary issuers, directories, access files and databases. The synthetic tenants share a region and reuse account names, object names and deployment names. Tests exercise the HTTP handlers and standalone recovery programs. The results cover two local instances. Shared hosting, failover across machines and real ticket delivery remain untested.

## 值班人员操作 / Operator procedure

1. 暂停周期检查和审计交接，记录每个租户待处理页、已确认位置、原始摘要与管理员目录代次。退出工作台。将来源、授权、独立保存的期望摘要和新的目标目录分开。每次只操作一份库。
2. 在受控目录内按[恢复手册](workbench-recovery.md)执行备份或恢复。身份模式要求现行目录和管理员权限。核对 `directory_generation`。旧目录、同代冲突、错误范围、撤权、损坏页、无对应待处理页的审计确认都会阻止发布。失败后隔离副本，保留源文件。
3. 恢复报告中的 `snapshot_digest` 和 `snapshot_bytes` 指向原输入。更高代次的目录会在**新副本**里更新授权下限，此时额外返回 `restored_digest` 和 `restored_bytes`。对新目录再备份，和更新后的两个值核对。不存在这两个字段时和原输入核对。日志末端、案件、原件、来源窗口、派发去重记录及审计位置仍须相等。
4. 独立复核人核对租户、成员、当前来源授权和接收端记录。重新登录后，对已确认页禁止再次提交。待处理失败页必须经人工批准才重试同一批次，核对唯一回执后推进一次。恢复命令不启动计时器或外发。是否恢复外发需要另外批准。
5. 回退前冻结新写入并核对增量。保留当前目录代次，不得为兼容旧程序恢复旧授权。旧程序能读回演练中的已更新数据，但缺少本次恢复与审计检查。遇到不兼容时保留经过复核的新副本，停止处理。单独保管最近的授权记录和快照摘要。若数据库和目录都被还原到同一历史版本，仅凭这一对文件无法证明它们是最新的。

1. Pause checks and audit delivery. Independently record each tenant's pending page, acknowledged position, expected snapshot digest and current directory generation. Close the workbench. Keep policy, evidence and destination apart.
2. Follow the [offline procedure](workbench-recovery.md) in a controlled directory. Check current administrator membership and `directory_generation`. Stop on scope, authority, journal or audit cursor errors. Retain the source and isolate failed copies.
3. On restore, `snapshot_digest` and `snapshot_bytes` identify the original input. A newer directory advances the minimum accepted generation on the new copy only. If present, compare `restored_digest` and `restored_bytes` with a fresh backup of that copy. Otherwise compare with the original. Reconcile the journal head, cases, originals, source windows, dispatch and audit cursors.
4. Require an independent check of membership, current source grants and receiver records. Sign in again. Retry the identical failed page only after approval. Accept its unique receipt once. The recovery command never starts the timer or delivery. Permission to resume operations is separate.
5. Freeze writes and reconcile changes before rollback. Preserve the current directory generation. A prior reader can open the tested image but lacks the new validation. Keep the verified copy if rollback fails. Independently retain the latest authority and snapshot record. Reverting both the directory and database to matching historical copies cannot establish freshness.

启用身份目录时，独立保管人在恢复前保留当前有效目录的规范化摘要。预检和恢复可使用 `--expect-directory sha256:…` 校验该值，即使旧目录和旧备份自身一致，摘要不同也拒绝恢复。成功报告中的 `directory_anchor_matched` 说明指定的摘要已核对，独立授权和目录保管流程仍然适用。参见[恢复预检](recovery-preview.md)。

For identity-backed recovery, independently retain the current valid directory's canonical digest before recovery. Pass it as `--expect-directory sha256:…` to inspection or restore. A matching historical directory and backup are rejected if the independent expected digest differs. The successful report's `directory_anchor_matched` records this comparison. Independent authority and directory custody remain essential. See [recovery inspection](recovery-preview.md).

## 执行结果 / Evidence

Windows amd64 · Go 1.27.5 · 2026-12-26 UTC · `-shuffle=1798259719601798500 -count=3`. Each trial ran 40 reads including eight original downloads and eight writes concurrently. No response included a peer tenant's data. Both personal inbox acknowledgements persisted. Separate queued-write and pending-download checks returned 401 on withdrawal. The other tenant proceeded. Rejoining did not reactivate the old session.

每轮 48 个并发请求，另测撤权时正在排队的写入和未送出的附件。重开两次后逐项比对，已完成的派发没有重复执行。两边均保留 5 案、2 份原件、1 份目录和 1 个关联，2 份审计确认中仅失败页人工重试 1 次。表中为本机耗时，包含临时目录和子进程开销，不能据此承诺生产恢复时间或可用性。

| Tenant | Journal / dispatch events | Directory | Audit acknowledged + pending | Backup ms, three trials | Restore ms, three trials |
| --- | --- | --- | --- | --- | --- |
| `example-enterprise` | 20 / 16 | 4 | 15 + 1 | 101.4412, 96.0092, 106.0084 | 45.6089, 41.7830, 50.6697 |
| `second-enterprise` | 17 / 0 | 1 | 12 + 1 | 96.4575, 93.9635, 97.6782 | 37.1034, 32.7166, 34.8542 |

The second tenant has an independent synthetic gateway and observer export. Its scope does not permit the embedded check driver. Each restored site matched the original while paused. One approved retry per site reproduced the pending page, then advanced the cursor by one record. These small local timings include process and filesystem overhead. They do not establish service recovery targets.

### 跨版复现 / Reproduce the version check

Run the following commands from the repository root using a trusted checkout of the [pre-change build](https://github.com/Coff0xc/catchclaw/commit/8b7430146244c4f0714d4baa3d5b1f53ae63b674) in an empty temporary directory. The build job uses a pinned source revision and an existing Go dependency cache. Only the opt-in test compiles a second program.

```sh
go -C go test -shuffle=1798259719601798500 -count=3 -v -run '^TestTenant' ./internal/enterprise/workbench
base="$(mktemp -d)"
git archive 8b7430146244c4f0714d4baa3d5b1f53ae63b674 go | tar -x -C "$base"
CATCHCLAW_RECOVERY_BASE_GO="$base/go" go -C go test -mod=readonly -count=1 -v -run '^TestTenantRecoveryAcrossVersions$' ./internal/enterprise/workbench
```

每组完成 5 次独立调用。旧版备份 → 新版恢复 → 新版备份 → 旧版恢复 → 新版备份比对。两组各为 13 案、9 份原件。本地策略组有 4 条日志、14 条派发事件，逻辑快照一致。身份目录组有 1 条日志，目录从 1 升至 2，复读仍为 2。原库字节不变。临时源码目录仅用于本次测试。

Both five-operation round trips passed locally. The local-policy fixture retained four entries and 14 dispatch events with an identical snapshot. The directory fixture retained one business entry and advanced to generation 2 before the restored workspace served a request. The original files remained byte-identical.

[Concurrent requests](../../go/internal/enterprise/workbench/tenant_concurrent_test.go) · [Reconciliation](../../go/internal/enterprise/workbench/tenant_recovery_test.go) · [Regression cases](../../go/internal/enterprise/workbench/tenant_regression_test.go) · [Cross-build test](../../go/internal/enterprise/workbench/tenant_versions_test.go)
