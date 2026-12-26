# 核对供应链案件覆盖 · Reconcile supply cases

[#249](https://github.com/Coff0xc/catchclaw/issues/249) · [三步公告演练 · Advisory walkthrough](advisory-operations.md) · [公告撤回 · Withdrawals](advisory-status.md)

**先看工作区，再看选中的公告。** 合成发现报告包含 8 个供应链案件。7 个可以精确关联公告，另 1 个需要补证。每个案件只计一次。这个数字只覆盖已导入的案件，不能推断企业有多少未登记的部署或依赖。

**Check the workspace before the selected advisory.** The synthetic discovery report contains eight supply cases. Seven match advisories and one needs additional evidence. Each case appears once. The counts cover imported cases only. They say nothing about deployments or dependencies absent from the workspace.

## 在本机复现 · Reproduce locally

从仓库根目录运行以下命令，在新的本机工作区打开终端显示的地址。Run this from the repository root and open the displayed address in a fresh local workspace.

```sh
go -C go run ./cmd/catchclaw-workbench
```

1. 进入 **供应链公告**（`#advisories`），选择 **载入发现**。打开 **尚未匹配公告的案件** 下的 `plugin-other`。它与另一个插件同名同版本，发布方和来源不同，缺少公告编号。请回到本案核对绑定并向供应商补证。
2. 选择 `DEMO-PLUGIN-01`。三个部署分别是受影响的 `plugin-live`、版本不在公告范围内的 `plugin-unlisted` 和持续观察的 `plugin-clean`。厂商将 `5.3.0` 列为修复版本，单凭这一条运行观测不能建议关单。
3. 按顺序选择 **载入升级复核** 和 **载入回退**。这两步只更新 `mcp-live`。重开属于受影响案件，不能再加进总数。
4. 从工作台载入完整样例。它还包含模型和插件的独立复核。核对 `plugin-live` 新增的关单建议和 `plugin-clean` 未变的持续观察状态。

1. Under **Advisories**, choose **Load discovery**. Open `plugin-other` under **Cases without an exact advisory match**. Another plugin has the same product name and version, but this one has a different publisher and origin and lacks an advisory ID. Check the binding and obtain the matching vendor statement.
2. Select `DEMO-PLUGIN-01`. Its three deployments are `plugin-live` (affected), `plugin-unlisted` (version outside the listed releases) and `plugin-clean` (monitoring). Observing vendor-fixed version `5.3.0` alone cannot support a closure recommendation.
3. Choose **Verify upgrade**, then **Load rollback**. These stages update `mcp-live` only. The reopened case already contributes to the affected count.
4. Load the full workbench sample. It includes separate model and plugin reviews. Confirm the recommendation for `plugin-live` and continued monitoring for `plugin-clean`.

| 公告与材料 · Advisory and evidence | 总数 · Total | 受影响 · Affected | 待补证 · Pending | 建议关单 · Recommended | 持续观察 · Monitoring | 其中重开 · Reopened |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| PLUGIN · 发现或仅复核 MCP · Discovery or MCP-only stages | 3 | 1 | 1 | 0 | 1 | 0 |
| PLUGIN · 完整样例 · Full sample | 3 | 0 | 1 | 1 | 1 | 0 |
| PLUGIN · 单独的撤回测试 · Separate withdrawal test | 3 | 0 | 3 | 0 | 0 | 0 |
| MCP · 发现 · Discovery | 3 | 2 | 1 | 0 | 0 | 0 |
| MCP · 升级复核 · Verified upgrade | 3 | 1 | 1 | 1 | 0 | 0 |
| MCP · 回退 · Rollback | 3 | 2 | 1 | 0 | 0 | 1 |
| MODEL · 发现 · Discovery | 1 | 1 | 0 | 0 | 0 | 0 |
| MODEL · 完整样例 · Full sample | 1 | 0 | 0 | 1 | 0 | 0 |

## 接口与边界 · API and limits

`GET /api/advisories` 沿用工作区查看权限。单条公告满足 `total = affected + pending + ready + monitoring`，其中 `reopened` 已计入 `affected`。有效公告下，当前结论为 `fixed` 或 `unaffected` 的案件计入持续观察。建议关单仍要求通过独立回读和业务复核。撤回或矛盾的声明会暂停相关版本判断。

工作区满足 `supply_total = sum(groups[].total) + len(unmatched)`。按完整案件 ID 求差集，组外只返回 `case_id`、`subject` 和固定原因码 `advisory_id_missing` 或 `match_unconfirmed`。点击案件仍使用原有权限。仅查看角色不能下载原报告、导出交接摘要或载入演练。合成核对不访问外部服务、不发送工单、不自动修改部署或关单。

The API keeps the existing workspace read permission. Each advisory has four mutually exclusive dispositions. A current vendor-fixed or unaffected observation belongs in monitoring. A recommendation requires independent readback and business verification. A withdrawn or contradictory statement suspends the affected version assessments.

The workspace count includes the exact case-ID complement of all groups. Each unmatched entry returns only its case ID, subject and a fixed reason code. Opening the case preserves existing access checks. A viewer cannot download originals, export a handoff summary or load exercises. The synthetic checks contact no external service, send no tickets, perform no deployment changes and close no cases.

下列测试覆盖部分导入、同名错绑、重复、权限、重启、撤回和独立复核。The following tests cover partial imports, same-name mismatches, duplicate reports, permissions, restart, withdrawal and independent review.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestAdvisoryCoverage' ./internal/enterprise/workbench
```
