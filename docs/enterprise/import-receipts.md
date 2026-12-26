# 导入确认与只读核对 · Import receipts and read-only comparison

[中文](#zh) · [English](#en) · [工作台 / Workbench](../../examples/enterprise/workbench/README.md) · [#288](https://github.com/Coff0xc/catchclaw/issues/288)

<a id="zh"></a>

## 浏览器没有收到确认时

1. 在**风险列表**查看最近一次写入时间、报告数和案件数。其他操作者、检查或复核也可能新增报告。仅凭时间或数量无法判断上一次操作是否成功。
2. 选择**仅核对文件，不导入**，重新选中原来的 Go 合成案件报告。内置材料请用**核对内置样例**。刷新或重启后，在风险列表展开**核对已导入的报告**。需要恢复同一份历史时，应重新打开原 `--state` 工作区。默认会话随服务进程退出而清空。
3. 核对结果列出所选份数、去重数、已有数和缺少数。文件改名或只调整 JSON 排版不会新增报告。若全部已有，直接查看案件。若仍缺报告，核对范围及内容后再明确发起导入。期间有其他写入时重新核对。
4. 明确拒绝的整批不会部分写入。按提示检查文件序号、UTF-8 JSON、重复字段、支持的报告、证据冲突、租户、区域及环境。每份最多 8 MiB，每批和每个工作区最多 32 份、合计 32 MiB。清单和原始输入不能当作案件报告导入。

核对按一次获准读取的完整快照执行。它使用导入的校验和容量限制，不占用报告编号，不改变案件、分派、已读状态、签收或日志。容量超限、内容冲突或权限不足时无法给出完整匹配结论。已有报告与本次材料相符只能证明当前存在相同内容。核对不识别导入人，不能证明是哪次请求保存了报告。浏览器不会自动重发导入，切换会话清除反馈。持久化工作区会保留已导入的报告原件，请只用合成材料。

<a id="en"></a>

## When an import reply goes missing

Open **Risk list** and review the most recent publication and report count. A colleague or a scheduled check may have saved other reports. Choose **Check files without importing** and select the same synthetic Go case reports, or choose **Check built-in sample**. After a reload, expand **Check for existing reports** on the risk list. Restart with the same `--state` to keep local history. An in-memory workspace ends with its server.

The result distinguishes selected files, distinct contents, existing reports and missing reports. A rename or whitespace change does not create a new report. If everything is present, continue with the case. Recheck if another publication intervenes. If something is missing, verify the contents and explicitly import only when ready. There is no automatic retry. A rejected batch publishes no files.

The operator must be allowed to import in this workspace. Check file position, UTF-8 JSON, duplicate keys, supported report type, evidence conflicts, tenant, region and environment. Supply reports individually, excluding manifests and raw inputs. Each file is limited to 8 MiB. A batch and a workspace are each limited to 32 reports and 32 MiB in total. A comparison uses the same limits and validation. It cannot complete when material conflicts or exceeds capacity. Presence at the time of a check cannot identify a request or its author.

## API and verification

- `POST /api/reports` and `POST /api/sample` keep their existing responses unless the client requests `X-CatchClaw-Import: v1`. A positive response identifies a confirmed transaction and separates added and skipped reports. Only known validation failures before publication receive a `rejected` code. Missing, unreadable or inconsistent receipts stay unconfirmed. Guidance uses a closed list of codes and optional one-based positions, never arbitrary response text or filenames.
- `POST /api/reports/inspect` and `POST /api/sample/inspect` run the same merge against one immutable authorized snapshot. A separate URL lets an older service reject inspection without writing. Only operators and administrators can compare. The read-only manifest exposes neither route. `GET /api/home` already carries the last report publication. Operators may request `latest_import` on `GET /api/cases` with the same version header. Duplicates preserve the previous publication time and original bytes.
- The two browser tabs use synthetic loopback traffic. The first consumes a real committed reply and drops it before the application receives it. The second loads an unrelated advisory. The first reports one present and one missing, survives a restart, and recognizes a repeated import. Checks cover a rejected mixed selection, a malformed reply, scope, sign-out and role changes. Seven import layouts passed, including English and Chinese at 390 px. Two combined runs passed 51 layouts each, with eight further keyboard layouts. The standalone `--core-only` switch retains the 44 layouts for older builds. Use `--import-only` or the full run to exercise comparison. The isolated workbench package tests, vet and lint passed on Windows.

```sh
go -C go test -count=1 -run '^TestImportReceipt' ./internal/enterprise/workbench
node scripts/workbench-smoke.mjs --bin ./catchclaw-workbench --import-only --screenshots
node scripts/workbench-smoke.mjs --bin ./catchclaw-workbench --core-only
node scripts/workbench-smoke.mjs --bin ./catchclaw-workbench --keyboard-only
```
