# 同区任务接管演练 · Supervised local dispatch

[#215](https://github.com/Coff0xc/catchclaw/issues/215) · [#28](https://github.com/Coff0xc/catchclaw/issues/28) · [K-H13](capabilities.md#group-h) · [常规派发 / Ordinary dispatch](dispatch.md)

**验收范围**　两个受监管的本机参与者，使用同一份专用事务库。主角色在派发前中断，备用角色接管后得到与常规引擎一致的五个任务。独立回执提交后丢失响应，再次接管和重试仍只接受一次。工作台保持原有共享单写者路径。本演练仅读取合成导出，仅写本机临时库，不向客户系统发请求。

**Scope**　Two supervised participants share one dedicated transactional file on one host. An interrupted check recovers five tasks matching the ordinary engine. A committed receipt survives a lost reply and a retry with a single acceptance. The workbench keeps its existing shared single writer. The drill reads synthetic exports and writes only temporary local state. It sends no requests to customer systems.

## 复现 · Reproduce

在仓库 `go/` 目录执行。首条命令包含独立测试子进程，其余角色切换通过同一宿主内的独立句柄和受控执行顺序完成。无需网络、凭据、真实源或运行中的工作台。

Run from `go/` with the project's Go dependencies already cached. The first command includes a separate test process. Other transitions use independent worker handles and controlled scheduling in one process. No network, credentials, live sources or running workbench are required.

```sh
go test -mod=readonly -count=3 -tags reviewintegration -run '^TestFailover' -v ./internal/enterprise/dispatch
go test -mod=readonly -count=3 -shuffle=on -tags reviewintegration -cover ./internal/enterprise/dispatch
go vet -mod=readonly -tags reviewintegration ./internal/enterprise/dispatch
go test -mod=readonly -count=1 -run '(Dispatch|Checks|Schedule)' ./internal/enterprise/workbench
```

[监管与执行 / Execution](../../go/internal/enterprise/dispatch/failover.go) · [事务与核对 / Transactions](../../go/internal/enterprise/dispatch/failover_store.go) · [双角色 / Handoff](../../go/internal/enterprise/dispatch/failover_test.go) · [失效与授权 / Fencing](../../go/internal/enterprise/dispatch/failover_fencing_test.go) · [跨进程 / Process restart](../../go/internal/enterprise/dispatch/failover_native_test.go)

## 本机操作 · Local operation

1. 宿主用 `CreateFailover` 新建专用库，传入[预置材料](../../go/internal/enterprise/workbench/material/perimeter.json)和独立的 `Supervisor`。重启使用 `OpenFailover`。缺失、空白、材料变化或校验不一致时停止，不能静默重建。普通 `Open` 和 `Attach` 拒绝受控库。
2. 监管器给出可信时钟、唯一健康角色、租户、区域、环境、连接器、当前来源授权代次和递增任期。任期有效时间为左闭右开，最长一分钟。切换、续期、重启及授权代次变化后均须使用更高任期。宿主调用 `Acquire`，只把返回的 `Worker` 交给选定角色。监管器不得回调调度库。
3. 各命令必须携带稳定的 `RequestID`。`Prepare` 或 `PrepareTick` 计算候选结果并登记一项待提交请求。`Commit` 再验角色与时效，在同一事务提交任务、报告、事件、请求键和核对结果。`Apply` 合并两步调用。已暂停的计划不能启动新定时窗口，仍可手动检查。撤权后不得读取旧任务和报告，管理员恢复授权后还须单独启用计划。
4. 切主先检查 `Acquire` 返回的 `Handoff` 或调用 `Reconcile`。比对 `Checkpoint` 的来源截止时间、任务集合、完整事件、请求索引与快照摘要。`Pending` 仅登记请求标识、摘要、任期、角色、顺序和时刻。用相同命令重新计算，沿用原窗口和任务 ID。`Last` 指示最新已提交请求，旧请求也会核对原幂等索引。已提交重试返回当前快照。请求内容冲突会被拒绝。
5. 待提交项最长保留十五分钟的执行资格，回执还受原任务到期时间限制。若原材料丢失或已过期，先核对未提交，再用 `Cancel(h.Pending)` 明确取消。检查 `Canceled`，重新发起时使用新请求 ID。中断期间无需上传真实材料。
6. 回退前结清待处理项，暂停定时，当前角色 `Release`，宿主在同一健康任期内 `Exit` 并 `Close`。随后用原材料和 `Open` 打开同一文件。任务、回执、撤权、事件和请求去重键保留，演练协调记录移除。已退出的库不再允许直接接管，要再次演练请新建独立库。

1. Create a fresh file using `CreateFailover` with the registered material and an independent `Supervisor`. Resume with `OpenFailover`. Missing or empty files, changed material and inconsistent evidence block recovery. Ordinary `Open` and `Attach` reject a protected file.
2. The supervisor selects one healthy worker and supplies trusted time, tenant, region, environment, connector, current source grant and an increasing term. Leases last at most one minute, inclusive at the start and exclusive at the end. Use a higher term for every takeover, renewal, restart or grant change. The host calls `Acquire` and gives only the selected participant its `Worker`. The supervisor must never call back into dispatch.
3. Supply a stable `RequestID`. `Prepare` or `PrepareTick` evaluates one candidate and records its pending intent. `Commit` rechecks the role and deadline and atomically saves tasks, reports, events, the request key and checkpoint. `Apply` combines both calls. Pause blocks new timer windows while retaining manual checks. Revocation hides previous tasks and reports. Administrator reauthorization leaves the timer off.
4. Inspect the `Handoff` from `Acquire` or `Reconcile` before retrying. `Checkpoint` binds source cutoffs, tasks, full journal, request index and snapshot. `Pending` retains only request identity, digest, term, worker, serial and time. Reproduce the same command to recover its original window and task IDs. `Last` identifies the latest commitment. Older retries still check the original index. A committed retry returns the current snapshot. A changed payload is rejected.
5. Pending work expires after fifteen minutes, or sooner at the original task deadline for a receipt. If the input is unavailable or expired, reconcile first and explicitly `Cancel(h.Pending)`. Inspect `Canceled` and use a fresh ID for replacement work.
6. For rollback, settle pending work, pause the timer, `Release` the worker and call `Exit` under the same healthy nomination. `Close` and use `Open` with the original material. Tasks, receipts, revoked state, events and idempotency keys survive. Exercise coordination records are removed. Start another drill on a new file.

## 同机取样 · Same-host observations

Go 1.27.5 · Windows/amd64 · 三轮原始耗时，单位毫秒，按首条命令取样。每列为独立运行。过期行每次取一百次拒绝的算术平均。其余行均为单次耗时，包含本机事务，跨进程行还包含测试进程启动。

Three raw runs of the first command in milliseconds. Expiry uses the mean of 100 refusals per run. Other rows measure individual operations including local transactions. The process row also includes startup.

| 操作 / Operation | 1 | 2 | 3 |
| --- | ---: | ---: | ---: |
| 正常首次启用 / Ordinary enable | 3.9876 | 2.6785 | 3.3947 |
| 受控首次启用 / Supervised enable | 5.9128 | 9.8338 | 6.5454 |
| 单写手动 / Ordinary manual | 2.8301 | 2.7088 | 2.7395 |
| 接管在途手动任务 / Acquire and retry pending manual | 9.0539 | 10.0066 | 7.5573 |
| 正常回执 / Supervised receipt | 7.1117 | 22.5120 | 8.5975 |
| 丢失响应后接管重试 / Acquire and retry after lost reply | 10.8636 | 7.6951 | 8.8131 |
| 拒绝已过期任期 / Expired lease refusal | 0.032005 | 0.029889 | 0.023940 |
| 重启并补到期窗口 / Reopen and complete pending windows | 29.6567 | 25.7524 | 26.0866 |
| 重启并重试已提交窗口 / Reopen and retry committed windows | 26.5250 | 21.1256 | 25.4748 |
| 释放、退出、普通重放 / Release, exit, reopen and replay | 23.4268 | 22.7485 | 23.1588 |
| 子进程接管并回读 / Child takeover, receipt and parent reopen | 312.7645 | 69.5933 | 66.5149 |

- 手动检查和独立回执合计 5 个任务、14 条事件、2 份报告、1 次回执接受。8 路同键并发只产生一轮。定时中断复原得到 5 轮、43 条事件。长回放为 25 轮、183 条事件，超过 128 条展示上限，回退后的快照字节及完整日志均与普通引擎一致。
- Manual dispatch and the independent receipt produced five tasks, 14 events, two reports and one receipt acceptance. Eight concurrent retries on one key produced one round. Timer recovery produced five rounds and 43 events. A 25-round run exceeded the 128-event display limit. The restored snapshot bytes and all 183 events matched the single-writer reference.
- 提交前分别注入健康异常、监管器失效、过期、时钟回退、任期切换、授权变化和有效期变化，均未发布结果。错区、旧任务、错误授权、缺少协调记录或损坏索引时停止。完整调度包三次打乱顺序回归通过，语句覆盖率 86.1%。
- Seven final-check changes rolled back publication, covering degraded health, missing authority, expiry, clock rollback, term, grant and lifetime changes. Wrong scope, superseded tasks, invalid grants and missing or damaged coordination evidence were rejected. Three shuffled runs of the dispatch package passed with 86.1% statement coverage.

## 边界 · Limits

[本地 bbolt 事务](https://pkg.go.dev/go.etcd.io/bbolt@v1.4.3#DB.Update)串行处理写入。每次检查会遍历完整日志和请求索引，受控首次启用也多了一次准备事务。受信宿主负责参与者身份、健康判断、时钟和任期。校验摘要仅用于发现本机证据不一致。未验证恶意管理员、整库回滚、网络分区、磁盘损坏恢复、多副本共识、数据复制、外部系统恰好执行一次或生产可用性目标。

Local bbolt serializes writers. This drill scans the entire journal and request index and adds a prepare transaction. The host is trusted for identity, health, time and term assignment. Checksums detect local inconsistencies. These observations cover neither a malicious host nor whole-file rollback, network partitions, storage recovery, replicated consensus, remote exactly-once execution or production availability targets.
