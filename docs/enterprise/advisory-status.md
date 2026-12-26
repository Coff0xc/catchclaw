# 公告撤回后的案件处置 · Cases after an advisory withdrawal

[工作项 #227](https://github.com/Coff0xc/catchclaw/issues/227) 延续[一条公告，三个部署](advisory-operations.md)。只使用本地合成报告。工作台不连接厂商，不认定真实版本安全，也不代替企业批准变更或关单。

This exercise extends [the three-deployment handoff](advisory-operations.md) with local synthetic reports. It never contacts a vendor, authorizes a deployment, verifies a customer incident or closes a case.

## 先看当前处置 · Read the current disposition

一项厂商声明可能影响多个部署。工作台在同一工作区快照中按租户、地域、环境、连接器、组件种类、发布方、产品、依赖来源和公告编号核对。每个部署、依赖槽位和绑定仍有自己的案件、负责人、版本、观测时间与历史。

A statement applies only to the same tenant, region, environment, connector, component kind, publisher, product, origin and advisory ID. Each deployment keeps its own slot, binding, owner, runtime observations and review history. The following totals cover **DEMO-MCP-01 only**.

| 已提交的合成材料 · Committed evidence | 受影响 · Affected | 待补证 · Pending | 建议关单 · Recommended | 关注点 · What to verify |
| --- | ---: | ---: | ---: | --- |
| 发现与升级复核 · Discovery and upgrade | 1 | 1 | 1 | `mcp-live` 曾通过复核，`mcp-secondary` 受影响，`mcp-unknown` 缺版本。Only the upgraded deployment has a recommendation. |
| 仅第一项上报撤回 · Withdrawal reported through one deployment | 0 | 3 | 0 | 三项暂停版本建议。The supplier no longer supports a version recommendation for any deployment. |
| 仅恢复厂商声明 · Corrected statement with the original runtime evidence | 1 | 2 | 0 | 第二项恢复受影响。The old 12:00 runtime for `mcp-live` cannot establish a recurrence after its 12:21 review. |

在 **风险概览**、**案件列表**、**全部待核查项** 和 **供应链公告** 交叉查看同一部署。补证期间打开 `mcp-secondary`，核对其部署截止时间仍为 12:05，原报告仍为受影响。当前结论变为待补证，公告观测及取证时间另列。可查看双语交接摘要。原来的已读、接单和签收有各自的记录，不能相互代替。

In **Risk overview**, **Cases**, **All work items** and **Advisories**, compare the same deployment. During the hold, open `mcp-secondary`. Its 12:05 deployment report still says **Affected**. The current status requires evidence and the advisory has separate timestamps. Open the bilingual handoff to check both windows. A read marker, assignment acceptance and evidence receipt are separate records.

## 在本机复现 · Reproduce locally

从仓库根目录运行以下命令。网页演练使用新的内存工作区。自动测试另外使用临时持久目录，覆盖重启和签收。

Run from the repository root. Start the browser exercise in a fresh in-memory workspace. The tests also reopen a temporary persistent workspace and exercise acknowledgements.

```sh
go -C go test -mod=readonly -count=1 -shuffle=on -v -run '^TestAdvisoryStatus' ./internal/enterprise/workbench
go -C go run ./cmd/catchclaw-workbench --reports internal/enterprise/workbench/sample --check
go -C go run ./cmd/catchclaw-workbench --open
```

1. 在 **供应链公告** 依次载入发现和升级复核，停在第二步。也可以在空工作区直接导入[发现报告](../../go/internal/enterprise/workbench/sample/supply-discovery.json)和[升级复核报告](../../go/internal/enterprise/workbench/sample/supply-mcp-repair.json)。
   In **Advisories**, load discovery and the verified upgrade. Stop before rollback. Alternatively, import the two linked reports into an empty workspace.
2. 在独立临时目录复制两份发现报告，各自只保留 `findings` 的第一项 `mcp-live`。按下表修改合成副本，保留其余字段和原始仓库文件。
   Make two copies of the discovery report in a temporary directory. Keep only the first finding, `mcp-live`, in each. Change the fields below on those synthetic copies only. Leave the runtime observation at 12:00. All timestamps use UTC on 2026-12-20.
3. 通过 **导入 Go 报告** 依次导入两份副本，每次刷新各页面并对照上表。
   Use **Import Go reports** for each copy in order. Check the totals after each import. The other advisories still appear in workspace-wide totals.

| 字段 · Field | 第一次导入 · `withdrawal.json` | 第二次导入 · `correction.json` |
| --- | --- | --- |
| `at`, `known_at` | `2026-12-20T12:45:00Z` | `2026-12-20T12:50:00Z` |
| `findings[0].evidence` 中角色为 `vendor` 的 `observed_at` · vendor observation | `2026-12-20T12:44:00Z` | `2026-12-20T12:49:00Z` |
| `findings[0].advisory.status` | `withdrawn` | `active` |
| `findings[0].advisory.releases` | `[]` | 保留发现报告列表 · Original list |
| `findings[0].decision` | `needs_evidence` | `affected` |
| `findings[0].reason_code` | `vendor_advisory_withdrawn` | `vendor_version_statement` |

## 判定与恢复 · Rules and recovery

- 以厂商观测时间排序，保留首次得知该状态的报告取证截止时间。查询时间变晚不能让旧声明覆盖新撤回。同一时点有矛盾声明时先补证。新有效声明仅能恢复与该声明相符的判断。
  Vendor observation time orders statements. The evidence cutoff records when that status became known. A later query of an older export cannot override a withdrawal. Contradictory statements for one observation time suspend recommendations until a newer statement resolves them.
- 公告更正不能替部署提供新回读。受撤回或冲突影响的旧关单建议须重新取得有效的厂商依据、运行回读和独立业务结果。复核通过后仍须由有权人员决定是否关单。
  Restoring a statement cannot refresh a prior closure recommendation. Check a fresh vendor statement, runtime readback and independent business result. A passing review still leaves closure to an authorized person.
- 撤回期间该案件不计入已确认风险签收。旧签收只留作历史。即使同批收到撤回和更正，仍须重新打开当前交接摘要并确认。使用原 `--state` 目录重启可恢复已提交材料，不会重发或重新签收。
  A held case leaves the confirmed-risk receipt count. Previous receipts remain historical. Even a single batch containing withdrawal and correction requires opening and acknowledging the new brief. Reopening the same `--state` directory reconstructs the decision without resending or acknowledging anything.

## 兼容范围 · Compatibility

`decision` 描述当前处置，`events[]` 保留每份原报告的结论与时间。挂起时可读取 `advisory_hold.local_decision`、`reason`、`status`、`vendor_at`、`vendor_known_at` 和 `group_id`。未挂起时省略 `advisory_hold`。原有 `--check` 继续省略交互式 `lifecycle`。重复导入不增加复发轮次或重复签收。

The optional `advisory_hold` separates the deployment-only assessment from the current `decision`. Raw `events[]` retain original results and cutoffs. The manifest checker uses the same disposition and keeps its existing omission of interactive `lifecycle`. Reimporting identical evidence cannot create another recurrence or receipt.

[工作区与重启验收 · Workspace and restart tests](../../go/internal/enterprise/workbench/advisory_status_test.go) · [迟到、独立复核和范围隔离 · Late evidence, independent review and isolation](../../go/internal/enterprise/workbench/advisory_status_late_test.go)
