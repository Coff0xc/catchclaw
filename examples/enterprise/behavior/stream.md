# 合成退款事件流

`risk stream` 读取单租户的已登记合成来源，持续记录授权、尝试和独立交易结果。输入是 NDJSON，每行提交一份原生来源导出或一条带审计引用的来源覆盖变化。每次确认提交同时保存源批次、原始规范化观测、按采集时间排序的批次目录及事件关系索引。重试同一份批次保留检查点，同一身份出现另一份批次内容会报错。

从仓库根目录运行，`$cli` 指向本地构建。

```sh
demo=examples/enterprise/behavior/demo
work="$(mktemp -d)"
common=(--policy "$demo/import-policy.json" --db "$work/refund.db" \
        --region eu-demo --environment prod-sim --connector refund-shared)
for source in business-ledger tool-runtime task-instances directory effective-permissions approved-tasks business-approvals; do
  jq -c '{source: .source_id, export: .}' "$demo/$source.json"
done | "$cli" risk stream "${common[@]}" --input - --task T-17 \
    --at 2026-12-20T10:10:00Z --known-at 2026-12-20T10:10:00Z --compare-full

"$cli" risk stream "${common[@]}" --task T-17 --at 2026-12-20T10:10:00Z --full-report --compare-full
```

默认结果包含任务、金额、决定、覆盖与最多 50 条证据引用。完整结果通过 `--full-report` 查询。`--compare-full` 在同一个只读快照内从全部可见观测复算 #52 报告，并逐字节检查；适合回归和独立核验。正常索引查询只展开该任务和相连身份的观测。权限基线与全来源覆盖仍参与求值。关联提示可召回待核事实，实际归属由 #52 使用独立身份和交易证据核对。

断流示例可以作为独立输入行提交。完成补录对账后，用 `reconciled` 和实际覆盖到的时刻另记一笔。历史查询按业务时点和已知时点分别筛选。

```json
{"coverage":{"source_id":"business-ledger","state":"gap","at":"2026-12-20T10:08:00Z","known_at":"2026-12-20T10:09:00Z","evidence_ref":"synthetic-feed-gap"}}
```

覆盖有缺口时，已经证实的违规继续显示，原本满足的任务进入待核状态。重启用原数据库与同一范围的现行授权文件继续。授权文件发生变化时重新导入获准源包，原来的 `risk behavior` 离线入口可直接复核已保存的来源导出。一个库由一个写入进程管理，进程内查询可并发读取事务快照。[bbolt 事务与文件锁](https://pkg.go.dev/go.etcd.io/bbolt@v1.4.3#hdr-Transactions)

合成入口与客户 #43 只读试点分开。实际跨平台来源、持续服务和执行前判定按 [#28](https://github.com/Coff0xc/catchclaw/issues/28) 的阶段证据推进。
