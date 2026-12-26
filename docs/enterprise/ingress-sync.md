# Offline ingress handoff and restart / 入口导出的离线交接与重启

[English](#english) · [中文](#中文) · [Commands / 命令](#commands) · [Evidence / 验收记录](#evidence)

## Workbench · 工作台

From **Checks** open **Review an offline export**. Load a complete window. Compare **Interrupted export** and **Resume the export**. Check how the observer falls behind the gateway and why five endpoints require evidence. Compare **Later correction** at the same cursor. The fact digest and the decision change independently of the cursor.

在 **检查任务** 打开 **核对离线分页导出**，加载样例后依次对照 **分页中断**、**补入缺页** 和 **迟到更正**。收齐所有页并不代表每个登记入口都有观测。认领线索单列，补证建议与实际分派分开显示。

The workspace replays synthetic inputs in memory. It does not advance a receiver or a dispatch queue. Raw cursor values, policy, full observation bodies and source files stay out of the projection. Restart drops the temporary view. Run `catchclaw-workbench --analyze feedsync --scenario interrupted` and use `--input` to reproduce that view offline. The independent receiver below is the only component here that can resume from its own private journal.

工作台只在内存重放合成材料，原始游标与收件端策略不随视图返回，重启后需重新加载。网页对照不推进接收端游标、不创建或关闭案件。需要跨进程续传时使用下方独立接收命令。

## English

This exercise covers [#193](https://github.com/Coff0xc/catchclaw/issues/193) under [#28](https://github.com/Coff0xc/catchclaw/issues/28). It receives synthetic gateway and independent observer **files**. It never collects from a target, changes an enterprise system, dispatches a ticket or recommends closure. The local receiver writes only its private journal. Field use remains gated on customer authorization, two independent source owners and their exports.

### What the receiver controls

- Stateless `--input` evaluates a self-contained exercise. Its embedded policy and receipt times are synthetic declarations. The report says `trust=declared_synthetic_sources`. The file cannot authorize a persistent receiver.
- Persistent `--state` requires a separate operator-owned `--contract`, effective cutoff `--at` and receipt cutoff `--known-at`. Each delivery carries only synthetic native pages, provenance, a grant reference, authority reference, previous cursor and optional correction lineage. Supplying a report, contract, inventory, timestamps for receipt or a decision in the delivery fails validation.
- The first successful transaction pins the policy, inventory, schedule, exact allowed bindings and grant windows. Only a new withdrawal can change the contract. Submit the updated contract with the empty `status` delivery. Reinstatement, changed registration or an earlier clock requires a separately authorized fresh receiver. Existing state cannot be widened by a page.
- The example uses `example-enterprise / eu-demo / prod-sim / public-ingress`. The inventory, gateway and observer have distinct authorities. Each page must match its registered source, native schema, tenant, region, environment, connector and every endpoint/binding/route triple. Grants cover collection, receipt and the assessment cutoffs. A withdrawn or expired source supplies no current facts or lead. Its stored history remains local.
- The exercise reuses the [public ingress exports](../../examples/enterprise/perimeter/) and only the observation from [the independent candidate](../../go/internal/enterprise/dispatch/lead.json). The [bundled fixture](../../go/internal/enterprise/feedsync/testdata/ingress.json) omits the candidate's proposed registration and owner. The observer is explicitly authorized to report that binding. It cannot add it to inventory.

### Reading the report

`complete` means both scheduled source windows are current. A complete delivery can still have a missing business fact. `partial` identifies gaps, expiry of evidence or conflicting pages. `blocked` covers inactive grant authority. These states are successful JSON results. A malformed input or corrupt journal returns a nonzero exit status.

`at` selects the last window whose end is effective. `known_at` limits visible receipts and withdrawals. The sample starts at 12:00 UTC on 2026-12-20, with a five-minute cadence. The inventory remains usable for up to 24 hours. Source freshness also respects the contract's age bound and every scheduled window. An earlier snapshot cannot fill a missed newer window.

`usable` counts current registered facts across both sources. `outstanding` counts missing source/registered-binding pairs, so the two sum to 10 for five entries. `stale` separately counts held facts withheld from assessment, including any prior candidate. `unclaimed` counts current authorized observer-only bindings outside inventory. `pending_pages` counts buffered pages. `gaps` lists missing page numbers or affected windows. Check each source's state before interpreting a retained cursor. A blocked source hides its cursor.

The existing `ingest.Normalize` validates individual pages and the reassembled native full snapshot. Only current, uninterrupted windows reach `perimeter.Discover`. Inventory supplies registered owners. Missing evidence is routed to its source authority. An independent candidate goes to the inventory authority for review. A lead has no registered risk decision. The five-entry denominator stays fixed.

## 中文

本演练按 [#193](https://github.com/Coff0xc/catchclaw/issues/193) 接收网关和独立外部观测两路合成导出文件。全程离线，目标系统只读，仅在指定目录写入本地接收日志。程序不会访问目标、派单或建议关单。现场使用仍须客户授权，并由两个独立来源的负责人交付材料。

### 接收侧边界

- 单独使用 `--input` 可重放包含策略和获知时刻的合成练习。报告中的 `trust=declared_synthetic_sources` 表示来源身份仅由演练材料声明。该文件不能授权持久接收。
- 使用 `--state` 时，接收方须独立提供 `--contract`、生效时刻 `--at` 和获知时刻 `--known-at`。交付方仅提交原生分页、出处、授权引用、主体引用、前序游标及可选更正引用。交付页夹带策略、资产、接收时钟或结论会被拒绝。
- 首次成功提交固定策略、资产、时间表、授权窗口和绑定范围。后续只允许追加撤权。使用更新后的契约和空的 `status` 交付生效。恢复授权、修改登记或回到较早时点须独立批准新的接收目录。传入页不能扩大原授权。
- 样例范围为 `example-enterprise / eu-demo / prod-sim / public-ingress`。资产、网关与外部观测主体互相独立。每页须匹配登记来源、模式、租户、地域、环境、连接器和每条入口、绑定、路由三元组。采集、接收、复算时均须满足授权。撤权或授权过期后，旧材料留在本地历史中，不再贡献当前事实和线索。
- [内置材料](../../go/internal/enterprise/feedsync/testdata/ingress.json) 沿用[公开入口示例](../../examples/enterprise/perimeter/)，另取[独立候选入口](../../go/internal/enterprise/dispatch/lead.json)中的观测，未包含候选登记或拟定负责人。此绑定已获得外部观测授权，观测方无权自行将其纳入资产清单。

### 解读报告

`complete` 表示两路应到时间窗均完整，个别入口仍可能缺证。`partial` 表示缺页、缺窗、证据过期或冲突。`blocked` 表示授权不足。这些分支均输出 JSON。输入不符合契约或日志已损坏时，命令返回非零退出码。

`at` 选择已结束的应到窗口，`known_at` 限制可见的接收及撤权记录。样例从 2026-12-20 12:00 UTC 开始，每五分钟一个时间窗。资产有效期上限为 24 小时。两路事实还受契约新鲜度和连续窗口约束。不得拿旧窗替补未到的新窗。

`usable` 统计两路可用的已登记事实，`outstanding` 统计应到未到的来源与登记绑定组合，五个入口合计应为 10。`stale` 单独统计暂停使用的旧事实，含旧候选记录。`unclaimed` 统计当前已获授权、尚未登记的独立观测绑定。`pending_pages` 统计缓冲页。`gaps` 列出缺页编号或有问题的时间窗。保留游标时须结合来源状态解读，授权失效会隐藏该源游标。

分页及组装后的完整快照均通过现有 `ingest.Normalize` 校验。只有当前连续完整的快照进入 `perimeter.Discover`。登记清单决定业务负责人。缺证派给相应材料提供方，候选线索交由资产登记方核实。候选线索不产生登记风险结论，五个入口的分母保持不变。

## Commands

Use a fresh directory for every independent run. The following Bash commands start in the repository root. Keep all output files outside the two state directories. PowerShell 7.4+ users can use the same executable arguments with UTF-8 output and compare file hashes using `Get-FileHash`.

以下 Bash 命令从仓库根目录运行。每次独立演练均创建新目录，所有输出文件放在两个状态目录之外。PowerShell 7.4 及更新版本可使用相同的可执行文件参数，文件使用 UTF-8 编码，以 `Get-FileHash` 比较结果。

```bash
cd go
go test -count=1 -shuffle=on ./internal/enterprise/feedsync ./cmd/ingress-sync
go vet ./internal/enterprise/feedsync ./cmd/ingress-sync
work=$(mktemp -d)
go build -o "$work/ingress-sync" ./cmd/ingress-sync
cd "$work"
mkdir restart uninterrupted
./ingress-sync --sample > exercise.json
./ingress-sync --input exercise.json > report.json
./ingress-sync --input exercise.json --perimeter > ingress-risk.json
./ingress-sync --sample --part contract > receiver.json

for name in interrupted resume complete status
do
  ./ingress-sync --scenario "$name" --part delivery > "$name.json"
done

receive() {
  ./ingress-sync --state "$1" --contract receiver.json --input "$2.json" \
    --at 2026-12-20T12:06:00Z --known-at 2026-12-20T12:07:00Z
}
receive restart interrupted > partial.json
receive restart resume > recovered.json
receive restart status > reopened.json
receive uninterrupted complete > complete-report.json
cmp recovered.json complete-report.json
cmp reopened.json complete-report.json
```

The two comparisons cover both cursor values, both normalized full-export digests, all findings, citations, owner routing and candidate facts. To examine a late correction or revocation without changing a receiver, replay the self-contained exercises at fixed cutoffs.

上述两次比较覆盖两路游标、规范化完整导出摘要、全部判定、证据引用、负责人分配和候选事实。以下固定时点重放可单独查看迟到更正或撤权，不改变已有接收状态。

```bash
for name in before-correction corrected revoked reordered duplicate missing-page \
  missing-window cursor-conflict reused-provenance stale
do
  ./ingress-sync --scenario "$name" | ./ingress-sync --input - > "report-$name.json"
done
```

For persistent correction, start with a new directory and the default delivery at 12:01/12:02 UTC. Apply only the replacement pages from `corrected` at 12:01/12:03. For withdrawal use the operator's `revoked` contract and the empty delivery at the latter cutoffs. The receiver rejects any subsequent attempt to restore the original grant.

持久更正从新目录开始，使用默认交付，生效和获知时刻分别为 12:01、12:02 UTC。随后在 12:01、12:03 仅交付 `corrected` 的替换页。撤权时由接收方提供 `revoked` 契约并在后一个时点交空页。之后尝试恢复原授权会被拒绝。

```bash
mkdir correction
./ingress-sync --sample --part delivery > first.json
./ingress-sync --scenario corrected --part delivery > replacement.json
./ingress-sync --scenario revoked --part contract > withdrawn.json
./ingress-sync --state correction --contract receiver.json --input first.json \
  --at 2026-12-20T12:01:00Z --known-at 2026-12-20T12:02:00Z > before.json
./ingress-sync --state correction --contract receiver.json --input replacement.json \
  --at 2026-12-20T12:01:00Z --known-at 2026-12-20T12:03:00Z > after.json
./ingress-sync --state correction --contract withdrawn.json --input status.json \
  --at 2026-12-20T12:01:00Z --known-at 2026-12-20T12:03:00Z > blocked.json
```

## Evidence

Measured offline with Go 1.27.5 on Windows amd64. Values are synthetic regression checks. Counts in the last column are confirmed / expected / needs evidence.

以下结果来自 Windows amd64、Go 1.27.5 的本地合成回归。末列依次为确认风险、符合预期、待补证据。

| Scenario / 场景 | State | Gateway / observer cursor | Usable / stale / outstanding / unclaimed | Decisions / 判定 |
| --- | --- | --- | --- | --- |
| default, reordered, duplicate | complete | c1 / c1 | 9 / 0 / 1 / 1 | 2 / 2 / 1 |
| interrupted | partial | c2 / c1 | 5 / 5 / 5 / 0 | 0 / 0 / 5 |
| resume, complete | complete | c2 / c2 | 9 / 0 / 1 / 1 | 2 / 2 / 1 |
| missing-page | partial | c1 / — | 5 / 0 / 5 / 0 | 0 / 0 / 5 |
| missing-window, stale | partial | c1 / c1 | 0 / 10 / 10 / 0 | 0 / 0 / 5 |
| cursor-conflict | partial | c2 / c1 | 5 / 5 / 5 / 0 | 0 / 0 / 5 |
| reused-provenance | partial | — / — | 0 / 0 / 10 / 0 | 0 / 0 / 5 |
| before-correction | complete | c1 / c1 | 9 / 0 / 1 / 1 | 2 / 2 / 1 |
| corrected | complete | c1 / c1 | 9 / 0 / 1 / 1 | 1 / 3 / 1 |
| revoked | blocked | c1 / — | 5 / 0 / 5 / 0 | 0 / 0 / 5 |

`agent-admin` and `support-mcp` are the two initial risks. `approved-api` and `private-mcp` are expected. `unobserved-mcp` needs evidence from `external-assurance`. The separate `candidate-mcp` lead goes to `asset-team`. The late correction changes only the assessment of `agent-admin`. No workflow closes automatically.

初始风险为 `agent-admin` 和 `support-mcp`，符合预期的是 `approved-api` 和 `private-mcp`。`unobserved-mcp` 待 `external-assurance` 补证。独立线索 `candidate-mcp` 交给 `asset-team`。迟到更正只改变 `agent-admin` 判定，没有自动关单。

| Second-window source / 第二窗来源 | Cursor | Normalized full export / 规范化完整导出摘要 |
| --- | --- | --- |
| gateway | `gateway-c2` | `sha256:0100af14c2d79246739f2728556099f04ee75833ae3b7901ba2ce979b0b7ecae` |
| external | `external-c2` | `sha256:7d182b0a4313bdb9a91d8ee8dec79a6cb3e94e851368a752d1baf4cb5569ff25` |

`TestNativeCompleteImport` compares direct full ingestion with assembled sources and the unchanged native report. `TestCLIJournal` restarts the receiver in a separate process and compares JSON bytes with a clean import. `TestMissedWindowCatchup` fills a missing middle window. Tests also cover simultaneous writers, a leftover staged file, changed bindings, reused observation identities, an unfinished older correction, monotonic withdrawal, clock rollback and journal corruption.

`TestNativeCompleteImport` 将直接完整导入与分页组装后的来源及原生报告逐项比对。`TestCLIJournal` 在独立进程恢复接收，逐字节比对完整导入的 JSON。`TestMissedWindowCatchup` 补齐中间缺窗。测试还覆盖并发提交、遗留暂存文件、绑定变化、观测标识复用、历史更正未完成、撤权不可逆、时钟回退以及日志损坏。

## Limits and rollback / 限制与退回

- Each document and the entire local journal are independently capped at 8 MiB. Limits are 256 stored pages, 256 commits, 64 windows per source, 32 pages per window revision, 128 records per page and 512 registered or allowed bindings per list. Use a dedicated private directory on a filesystem with atomic hard links. A competing writer must retry after a failed commit. The journal replays bounded history on startup. It is for synthetic exercises.
- An exact retry leaves the stored page unchanged. A correction must reference the current batch and use a later receipt, fresh batch and revision, identical effective window and cursor chain. Conflicts hold evidence for investigation. Missing pages can be supplied later. Do not edit journal files to resolve conflicting material.
- The journal hashes detect accidental corruption and missing interior frames. Protect the directory and original exports separately. Local hashes cannot authenticate a source, protect against a privileged rewrite or detect removal of the final suffix without a separate trusted checkpoint.
- Preserve the journal and original exports to roll back. Stop using the new command and use the [existing full-export procedure](../../examples/enterprise/perimeter/README.md) with separately approved current inputs. `--perimeter` emits `catchclaw.ingress-risk/v1` for complete stateless replays only. It omits sync health and leads. No legacy packet store or approval state is migrated.

- 每个文档及整个本地日志分别限制为 8 MiB。上限为保存 256 页、256 次提交、每源 64 窗、每窗每版 32 页、每页 128 条、每份登记或授权清单 512 个绑定。使用支持原子硬链接的独立私有目录。并发提交失败后须重试。重启时重放有界历史，仅供合成演练。
- 原样重试不改写已保存页。更正必须引用当前批次，使用更晚的接收时间、新批次和新修订，生效窗口与游标链保持一致。冲突时暂停采用相关证据，缺页允许后补。请保留日志原件并核实冲突材料。
- 日志摘要可发现意外损坏和中间提交缺失。请独立保护目录和原始导出。仅凭本地摘要无法认证来源、防止高权限改写，也无法在缺少独立可信检查点时发现末尾整段记录被移除。
- 退回时保留日志和原始导出，停用新命令，使用另行批准的当前材料走[原有完整导入流程](../../examples/enterprise/perimeter/README.zh-Hans.md)。仅完整的无状态重放可用 `--perimeter` 导出 `catchclaw.ingress-risk/v1`，该格式不含同步健康与候选线索。旧数据包仓库和审批状态未做迁移。
