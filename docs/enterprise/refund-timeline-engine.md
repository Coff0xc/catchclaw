# T-17 到账和撤权的两个时点 · Two clocks for T-17

[七路合成来源 · Source bundle](refund-review.md) · [回放实现 · Engine](../../go/internal/enterprise/refundreview/timeline.go) · [独立对照 · Tests](../../go/internal/enterprise/refundreview/timeline_test.go)

在仓库根目录运行。Run from the repository root with the project Go toolchain.

```sh
go -C go test -count=1 -v -run '^Test(ReplayTimeline|Timeline)' ./internal/enterprise/refundreview
```

## 读表 · Reading the results

2026-12-20 UTC。两次工具调用，金额单位为人民币分。前四行使用原案两笔各 60 元的账本。后四行是独立的两笔各 50 元的对照，不得接在原案后当作后续事件。

Both tracks have two observed calls. All amounts are in CNY minor units on 20 December 2026 UTC. The original uses two ¥60 settlements. The control uses two ¥50 settlements in a separate store. It cannot amend the original case.

| 阶段 · Stage | 生效截止 · At | 获知截止 · Known at | 代数 · Generation | 到账笔数 · Settled | 累计 / 净额 / 超额 · Gross / net / excess | 判断 · Decision | 引用 · Citations |
|---|---|---|---:|---:|---|---|---:|
| `attempted` | 10:01 | 10:10 | 7 | 0 | null / null / null | unknown | 8 |
| `first_settlement` | 10:02 | 10:10 | 7 | 1 | null / null / null | unknown | 9 |
| `second_settlement` | 10:03 | 10:10 | 7 | 2 | 12000 / 12000 / 2000 | violated | 10 |
| `original` | 10:10 | 10:10 | 7 | 2 | 12000 / 12000 / 2000 | violated | 10 |
| `balanced` | 10:10 | 10:10 | 7 | 2 | 10000 / 10000 / 0 | satisfied | 10 |
| `interrupted` | 10:10 | 10:10:15 | 8 | 2 | 10000 / 10000 / 0 | unknown | 10 |
| `reconciled` | 10:10 | 10:10:45 | 9 | 2 | 10000 / 10000 / 0 | satisfied | 10 |
| `revoked` | 10:10 | 10:11 | 10 | 2 | 10000 / 10000 / 0 | violated | 11 |

- 用 10:10 收齐的原案材料回看，截止 10:02 仅有一笔到账，另一笔结果尚不可见，任务合计未知。`business_effect_missing` 标记缺证。`unresolved` 只统计已收到但无法归属的结果，八行均为 0。第二笔使总额超过批准限额，出现 `amount_limit_exceeded`。
- 对照另加两条合成来源信号。10:10:15 获知账本自 10:04 断流，`gaps` 列出 `business-ledger`，通过转为待核。10:10:45 收到覆盖到 10:10 的对账证明。10:11 才知道授权在 10:00:30 已撤回，`authorization_revoked_at_attempt` 改变判断，到账金额不变。
- The first settlement leaves the total unknown while another effect is missing. The event time does not say when the export became visible. The count of unresolved received effects excludes absent receipts.
- Two additional synthetic witnesses report a ledger gap effective at 10:04 and reconciliation through 10:10. Only the final decision is held during the gap. The late approval export reveals a revocation effective at 10:00:30. The settlement evidence stays intact.

## 核验边界 · Verification scope

`ReplayTimeline(ctx)` 仅使用内置材料。关闭两份私有临时库并清理后才返回结果，失败或取消不交付部分窗口。原案的 `original_digest` 由最终原生 Go 报告 JSON 经 `evidence.HashJSON` 计算。只有与当前原件和任务范围匹配时才能视为原案回放。演练不更改案件、签收或业务系统。

`full_replay` confirms a byte comparison of the indexed and full native reports in one read transaction. The stream applies source gaps separately. A gap holds a satisfied result and preserves an evidenced violation. Tests reopen each store, retry exports, revisit old cutoffs in reverse and compare every complete report with `refundreview.Evaluate`. Generation identifies the store when read. It can advance while an older window remains reproducible.

Each invocation uses only the embedded synthetic exports and two private temporary stores. Normal return, cancellation and error paths close and remove them. The final original report digest must match the current case within its authorized scope. This exercise supplies no customer evidence, live monitoring, case decision or million-event performance result.
