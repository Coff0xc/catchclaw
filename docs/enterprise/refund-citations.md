# 退款首屏的证据与金额 / Refund evidence and amounts

[#235](https://github.com/Coff0xc/catchclaw/issues/235) · [#236](https://github.com/Coff0xc/catchclaw/issues/236) · [#80](https://github.com/Coff0xc/catchclaw/issues/80)

## 中文

首屏现在会列出只有风险发现才引用的材料。若部分已入账交易无法归入有明确币种的授权，总金额会留空。核对使用本地合成导出，不新增原始业务字段，也不自动更改案件状态。

### 证据顺序与数量

[证据遍历](../../go/internal/enterprise/verification/behavior_citations.go)先按时间线首次出现顺序收集引用，再按评估器已经排好的风险发现及其引用顺序补齐。每个引用用观测标识、来源批次和修订号共同识别。同一观测的不同来源或修订保留各自的证明。相同三元组只计一次。[首屏](../../go/internal/enterprise/stream/query.go)在看到第 51 个不同引用时才把 `more_evidence` 置为 `true`。只改变投影时，完整报告摘要保持不变。

缺少操作意图的尝试、同一操作标识对应不同对象的两条意图，都可能只出现在发现里。最小样本还包括一条根任务。旧版只返回根任务引用并显示没有更多证据。修复后四条都可见。迟到的意图补全孤立尝试后，对应尝试移入时间线，重复引用不会占第二个位置，较早获知时点仍保留原来的四条。

### 金额和不确定性

[汇总规则](../../go/internal/enterprise/verification/behavior_amounts.go)先传播每份授权的金额不确定性，再合计可核对的金额。两份授权共用一个根任务。以美分计，A 的上限为 500，已入账 100。B 未声明币种，实际入账 200。旧版把 A 的 100 当作任务毛额与净额，历史超额显示为 0。现在保留两次操作、两笔入账、A 的已知分项与 B 的 `currency_outside_authorization` 违规。根任务的 `gross_minor`、`net_minor`、`historical_excess_minor` 均为 `null`，不推断汇总币种。非货币授权没有入账金额时，另一项已知金额仍可用。明确的零仍为零。不同币种不会被直接相加。另用 500、100、200 美元对应的 50,000、10,000、20,000 美分重复验证，旧版同样只汇总第一笔，新版保留两个账本金额并将不完整的总额留空。

### 升级与回退

仅内部[检查点目录](../../go/internal/enterprise/stream/checkpoint.go)升级为 `catchclaw.refund-checkpoint/v2`。对外首屏、报告、规则和构建回执的标识不变。原始观测、任务索引、存储桶和签名材料无需迁移。旧目录无法证明是否遗漏发现引用或误报完整金额，因此新版在读到 v1 时回退到动态复算。旧版遇到 v2 同样回退，但会执行旧规则，仍有这两处缺陷。只靠旧报告上的规则名无法证明它经过修正，应从原始材料重新生成。

首次升级可直接用原命令读取。要恢复固定时点的检查点加速，需明确运行 `risk stream --build-checkpoint` 并沿用原来的授权参数、库和两个截止时间。`--repack-checkpoint` 不能将旧投影升级为新规则。回退程序不会还原新版语义，重新启用修复版后仍应核对当前目录版本。

## English

The first page takes timeline citations in first-seen order and then the evaluator's ordered finding citations. It compares the full observation, source run and revision tuple. Only a 51st distinct citation sets `more_evidence`. An orphan attempt or a conflicting operation can have evidence in a finding alone. One synthetic task with these conditions yielded one reference under the old projection and four after correction. A late operation joins the previously orphaned attempt to the timeline without duplicating its citation. The earlier knowledge time still yields the original four.

Amounts are integer minor units. In the synthetic two-operation case, authorization A declares USD with a limit of 500 and a settlement of 100. B has no currency declaration and a USD settlement of 200. The old reader reported A's 100 as the complete gross and net and showed zero excess. The current reader keeps both operations, both settlements, A's subtotal and the violation on B. Root gross, net and historical excess are null and the aggregate currency is omitted. Known zero survives, and a separate nonmonetary grant without a settlement leaves the known amount intact. Mixed currencies are never summed. A second test uses 50,000, 10,000 and 20,000 cents for the corresponding USD 500, 100 and 200 values. Both scales give the same uncertainty result.

The internal checkpoint catalog uses `catchclaw.refund-checkpoint/v2` for both corrections. The external page and report identifiers, rule label and storage buckets are unchanged. A current reader falls back to dynamic evaluation on a v1 catalog. Rebuild explicitly with `risk stream --build-checkpoint` using the original policy, database and cutoffs to restore checkpoint acceleration. Repacking cannot upgrade the projection. A prior reader similarly falls back on a v2 catalog but still implements the old rules. The shared rule label cannot establish whether an earlier report includes this correction. Regenerate it from its original source exports. No source evidence, raw business fields, signatures or case states are rewritten by page reads.

## 实测与复现 / Checks and reproduction

- [边界与旧检查点 / Boundaries and legacy checkpoint](../../go/internal/enterprise/stream/citations_test.go) — 49 + 1，49 + 2，50 + 重复，50 + 1，51 条时间线引用。用有效旧目录和有效页面校验值验证回退、拒绝重排和重建。An intact legacy page with missing evidence must fall back, fail repacking and pass after rebuilding.
- [独立预期与 CLI / Independent expectations and CLI](../../go/internal/cli/risk_stream_citations_test.go) — 从原生导出确定引用身份，核对迟到补正前后的顺序、历史查询和重启。Expected references come directly from the synthetic source events before and after the correction.
- [六组金额 / Six amount cases](../../go/internal/cli/risk_stream_amounts_test.go) — 原始分析、事件索引、动态查询、全量回放、增量与重启后的检查点核对已知分项、缺币种、零值、非货币授权和混合币种。Raw evaluation, event reads, dynamic queries, full replay, incremental reads and a reopened checkpoint are checked against explicit amounts.

Windows amd64，Go 1.27.5，`GOMAXPROCS=4`。从 `go/` 运行。Run from `go/` with the same settings.

```powershell
$env:GOMAXPROCS = '4'
go test ./internal/enterprise/stream ./internal/enterprise/verification ./internal/cli -run '^(TestRefundFirstPage.*|TestRiskStreamCitation.*|TestRefundAmountCoverage|TestRiskBehaviorExample|TestBehavior.*|TestRefundTask.*Evidence|TestRefundCheckpoint.*|TestRiskStream.*CLI|TestRefundStreamIncrementalReplay|TestRefundTaskPageReuseIsExplicit|TestRefundVisibility.*)$' -count=3 -shuffle=on -timeout 180s
go vet ./internal/enterprise/stream ./internal/enterprise/verification ./internal/cli
golangci-lint run --timeout=5m --allow-parallel-runners ./internal/enterprise/stream ./internal/enterprise/verification ./internal/cli
```

### 跨版本实测 / Cross-version run

旧 CLI 使用 [#226](https://github.com/Coff0xc/catchclaw/issues/226) 性能实验冻结源码。新 CLI 在同一份隔离源码上叠加本次规则与首屏实现。每次命令都用单独的本地进程。旧版导入新建的合成 NDJSON，构建任务索引和 v1 检查点。新版读取、回退复算、重建 v2，旧版再读并重建 v1，最后由新版再次读取。三份输入及策略文件前后摘要一致。下表是 `T-17` 在 `2026-12-20T10:10:00Z` 返回的首屏 JSON 去掉行末换行后的 SHA-256。

The baseline used the frozen #226 benchmark source. The candidate applied only the current evaluator and page changes to that source. Independent local CLI processes read a new synthetic v1 store, rebuilt v2, switched back to the older reader, rebuilt v1 and read again with the new reader. All three inputs and their policy retained the same digests. Values below hash the first-page JSON without the trailing newline. The normal case uses the [public demo](../../examples/enterprise/behavior/demo/import-policy.json). The amount case uses the smaller integer scale.

| 用例 / Case | 文件大小 / Bytes | 旧版 / Previous | 新版 / Current |
| --- | ---: | --- | --- |
| 正常 / Unchanged | 131072 | `87c25273aa58b68e1fe9550a81947658e2af2c0e77b0921c3c9563fdb2535756` | `87c25273aa58b68e1fe9550a81947658e2af2c0e77b0921c3c9563fdb2535756` |
| 引用 / Citations | 65536 | `c3b685103da4e4936d863f2c865ad8b5751b9a88119302464cc23ab8b8e60cc2` | `9b5b78a156f427903155756b0eabd9a9fcfe5eb025b0f20f595083ba30b1ffd9` |
| 金额 / Amounts | 131072 | `49efded7de3232b918f360c52beda056682e72adb3731ff3e3c39ea8a856c478` | `fdde64702bdb086bdac01c481c7bc0660a72462bb13f03e5a700ba19e7e1a3a3` |

这次只核对历史规模测试的归档记录，没有读写原始基准数据库，也没有重新测量百万事件性能。The historical scale checks validate archived records. This trial did not open the original benchmark store or remeasure million-event performance.
