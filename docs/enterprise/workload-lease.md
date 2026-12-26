# 入口接收器的短时工作负载许可 / Workload leases for an ingress receiver

[#210](https://github.com/Coff0xc/catchclaw/issues/210) · [入口分页与重启 / Source windows](ingress-sync.md) · [中文](#zh) · [English](#en) · [运行 / Run](#run) · [契约 / Contract](#contract) · [实测 / Evidence](#evidence)

<a id="zh"></a>

## 中文

**谁能在此刻处理这些导出？** 入口清单规定网关与观测方各能提供哪些记录。接收器还要确认当前工作负载可以使用这份材料。即使有完整的观测，接收许可过期也不能导入新页或读取状态。接收许可续期后，已撤回的观测来源仍然缺证。

这是隔离的本机合成演练。代理的测试替身只在测试进程中签发，私钥只在测试进程内存中存在。接收程序只需本地公钥、登记和两份签名文件，始终离线。没有连接 KMS、颁发客户凭据、证明机器身份或接管真实网关。工作负载引用由受信的运行环境预先登记，不能代替硬件或云平台的身份认证。

1. 将工作负载登记与当前代理响应放在受控的独立本地目录。和接收器状态、来源导出分开保管。发布方通过受控的本机文件替换更新授权。固定工作负载、租户、区域、环境、连接器、接收契约、密钥引用、信任根和代理位置。
2. 用 `--workload DIR` 和新的专用 `--state DIR` 执行首次导入。历史 `--at` 和 `--known-at` 只描述原始证据。短时许可用接收机器的实际时间，最长 5 分钟。当时钟不可信、服务不可用、文件不一致、代次回退、工作负载撤权或签名无效时应停止操作。
3. 读取已有状态须有专用 `ingress.status` 许可和 `--status-only`，提交空页，原样提供上次的业务时点、取证时点与来源撤销记录。`ingress.receive` 对应受控导入，包括去重和空页对账。工作负载授权记录和来源进度相互分离。
4. 轮换时保留同一密钥引用，更换用于核验许可的公钥并递增密钥版本。续期、改操作、撤权和恢复都要提高代理代次。检查接收端记录的代次与代理的独立授权记录。重试原始批次，按来源游标比对是否已经入账。
5. 受控日志保留最新观察到的授权代次和摘要。拒绝新页时，已经合法签发的撤权或新版本也可能单独入账。该记录没有业务页，不改变任何来源游标、撤销窗口或业务时点。普通模式和旧版均不能打开受控日志。启用和回退均须另建私有接收目录，经独立批准后只重放仍有权使用的原始导出和撤权记录，不移动、删改或降级原目录。

<a id="en"></a>

## English

**Can this workload process the evidence now?** The independent gateway and observer grants still control which sources and windows can contribute. A workload lease allows a specific local operation. A valid lease can never reactivate a withdrawn source. A missing lease prevents protected output even for a duplicate or status request.

The local broker test double signs only synthetic fixtures inside tests. Its private keys never leave test memory. The actual receiver verifies local public records offline. No customer KMS, live identity provider, production issuance, machine attestation or gateway connection is included. The operator enrolls a workload through independent OS controls. A workload reference alone cannot establish the process identity.

1. Keep the trusted registration and broker responses outside both the receiver state and sender staging areas. Pin tenant, region, environment, connector, contract, workload, stable key reference, trust root and broker location. Restrict writers independently. Use atomic local file replacement by the trusted publisher.
2. Start `--workload DIR` with a fresh, dedicated `--state DIR`. The actual receiver clock must fall within the five-minute maximum lease. Historical `--at` and `--known-at` never substitute for authorization time.
3. Use an `ingress.status` lease with `--status-only`, an empty delivery and exactly the last source cutoffs and withdrawal record. An `ingress.receive` lease permits controlled import, including idempotent retries and empty reconciliations. Each lease is bound to its operation.
4. Keep the stable reference when rotating the public verification key. Increase its version on rotation. Increase the broker generation on every rotation, renewal, withdrawal, action change or reactivation. Independently reconcile the highest generation with the broker before resuming an interrupted operation.
5. An authority-only record may survive a denied request. It carries no source pages and preserves both cutoffs and source withdrawals. The ordinary mode and prior reader refuse protected state. For migration or rollback, freeze the original directory. Use a new private location with separately approved enrollment and a replay of still-permitted original exports and withdrawals. Leave the original history intact.

<a id="run"></a>

## 运行 / Run

使用仓库 `go/` 目录和已准备好的依赖缓存。以下合成测试自行创建临时登记、代理与状态目录。无需生成任何凭据。第二条命令编译真实 CLI 并逐次启动独立进程。

Run from `go/` with dependencies already cached. Tests supply temporary operator registrations and broker responses. The second command builds the actual receiver and starts separate processes.

```sh
go test -mod=readonly -count=1 -run 'Protected|Workload' ./internal/enterprise/feedsync ./cmd/ingress-sync
go test -mod=readonly -count=1 -v -tags reviewintegration -run '^TestNativeWorkloadReceiver$' ./internal/enterprise/feedsync
```

已授权的本机合成接收器可沿用下列命令形式。`BROKER_DIR`、`STATE_DIR`、`CONTRACT`、`DELIVERY` 和 `EMPTY_DELIVERY` 指向接收端指定的位置。发送方只能提供 `DELIVERY`。这两次调用之间，代理需提高代次并切换到读许可。

For an independently provisioned synthetic installation, use the following command forms. All paths except the delivery are operator-controlled. The broker must switch to a new generation with a status lease between commands.

```sh
go run ./cmd/ingress-sync --workload BROKER_DIR --state STATE_DIR --contract CONTRACT --input DELIVERY --at 2026-12-20T12:06:00Z --known-at 2026-12-20T12:07:00Z
go run ./cmd/ingress-sync --workload BROKER_DIR --status-only --state STATE_DIR --contract CONTRACT --input EMPTY_DELIVERY --at 2026-12-20T12:06:00Z --known-at 2026-12-20T12:07:00Z
```

<a id="contract"></a>

## 契约 / Contract

[Source and file checks](../../go/internal/enterprise/feedsync/workload_broker.go) · [Publication checks](../../go/internal/enterprise/feedsync/workload.go) · [Receiver journal](../../go/internal/enterprise/feedsync/store.go) · [Synthetic issuer](../../go/internal/enterprise/feedsync/workload_test.go)

| 本地文件 / File | 受信材料 | What the receiver checks |
| --- | --- | --- |
| `enrollment.json` | 运维方持有的独立登记。固定范围、接收契约、工作负载、密钥引用与代理公钥 | `catchclaw.ingress-workload/v1`, synthetic mode, exact scope and connector, canonical contract digest excluding only append-only withdrawal timestamps, workload and key references, trusted broker public key |
| `current.json` | 代理根密钥签名的当前授权状态 | `catchclaw.ingress-broker/v1`, enrollment digest, strictly advancing generation for every change, key version and public key, active bit, exact permit digest for an active generation |
| `lease.json` | 当前版本密钥签名的短时许可。撤权时不使用 | `catchclaw.ingress-lease/v1`, same enrollment, generation and key version, matching action, UTC interval including the start and excluding the end |

The two signed files each contain `body` and `signature`. Signatures cover the [canonical body](../../go/pkg/catchclaw/evidence/canonical.go). Public keys and signatures use JSON base64 byte encoding. The receiver uses [Go's Ed25519 verifier](https://pkg.go.dev/crypto/ed25519#Verify) and [root-relative file access](https://pkg.go.dev/os#Root). Only bounded regular files at the three exact names are read. The 8 KiB limit applies to each broker file. Require owner-only permissions on Unix and a private ACL on Windows. The temporary signed fixtures illustrate [lease expiry and revocation](https://developer.hashicorp.com/vault/docs/concepts/lease) with a repository-specific format. They do not implement a Vault protocol.

租约校验与报告输出分开。成功时标准输出沿用原生接收报告，标准错误输出独立的 `catchclaw.ingress-access-event/v1`，只含操作、结果、观察时间和可用的授权代次及密钥版本。授权失败时不会输出报告，命令返回固定错误类别。受控日志不保存私钥、完整许可、签名、密钥正文、工作负载名或代理路径。来源材料本身仍按原接收器约定留在私有状态中。

On success stdout retains the original report. The protected receiver writes a separate `catchclaw.ingress-access-event/v1` to stderr with the operation, outcome, observation time and available generation and key version. Authorization failures produce no report. Errors use fixed categories. The journal stores approval metadata and digests alongside the original source records. It omits private material, complete leases, signatures, public keys, workload names and broker paths.

<a id="evidence"></a>

## 实测 / Evidence

Windows amd64, Go 1.27.5. Three shuffled test runs with `reviewintegration` passed with 90.0% receiver and 87.8% command coverage. Vet and lint passed. The six-client test also ran ten times separately. The local Windows environment had CGO disabled. The [native test](../../go/internal/enterprise/feedsync/workload_native_test.go) starts eleven independent processes. The [receiver suite](../../go/internal/enterprise/feedsync/workload_test.go) exercises publication timing and recovery. The [CLI arguments](../../go/cmd/ingress-sync/workload_test.go) cover mixed modes and missing files.

| 检查 | Result |
| --- | --- |
| 断流后轮换并补页 | Seven accepted pages leave the observer at `external-c1`. A previous lease is rejected after rotation. One resumed page advances the observer to `external-c2`. Both the resumed and status reports match the ordinary 15,116-byte report on the tested fixture. |
| 授权与来源分别撤销 | A retired workload remains retired on restart even after its old broker files return. A newer active workload cannot restore a withdrawn source. Five registered endpoints remain unverified. |
| 错租户、错区域、错环境、错引用与错操作 | Registration or action changes, missing broker files, malformed records, oversized data, invalid signatures, time limits and unapproved journal mode switches produce no report. |
| 发布时变更 | Withdrawal, expiry, renewal or broker failure before the hard link leaves seven receipts. Changing the operator contract before that link also prevents the eighth receipt. |
| 提交后中断 | A withdrawal or contract change observed after commit suppresses the response. The eight receipts remain available for reconciliation under a new permission. |
| 并发与回退 | Six concurrent clients request the last page. Exactly one adds it. Duplicates or interrupted output do not add another delivery. Corrupted authority-only frames are refused, even with a recomputed digest. |

**运行边界。** 受控模式与原接收器共用 8 MiB、256 条提交记录和 256 页的上限。受控来源页额外预留最后一个记录位置和 2 KiB，供授权代次变化使用。容量不足应冻结接收器，独立保留最新代次和历史摘要。不能通过裁掉旧记录扩大容量。代理和本机存储之间没有分布式事务。若在最后一次检查后才撤权，已提交的数据或已交付的字节不能追回。损坏、整目录回滚、未观察到的短暂变更以及时钟偏差需要操作者从独立服务复核最新代次。初次登记、私有目录、操作系统、代理和时钟均属于受信边界。生产前另需工作负载身份、服务可用性、审计集中保留和客户授权验收。

**Limits.** The receiver retains its 8 MiB, 256-frame and 256-page limits. Protected page publication reserves one slot and 2 KiB for authority changes. Freeze a full receiver and independently preserve its last generation and history. Never truncate it in place. Checks are point-in-time observations. The local broker and filesystem do not share a distributed transaction. Later withdrawals cannot recall bytes already released or undo a completed local commit. Reconcile the independent authority after storage failure, full-directory rollback, unobserved changes or clock uncertainty. Enrollment, OS permissions, local storage, the issuer and wall clock are trusted. Production approval still requires actual workload identity, broker availability, retained audit events and customer authorization.
