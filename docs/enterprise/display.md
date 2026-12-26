# 跨时区工作台 · Language and time zones

选择页头的 **UTC**，在原始时间旁显示另一个地区的日期、当地时间、当时的 UTC 偏移和时区名称。切换到 **仅原始时间** 可以撤销。设置会刷新视图，先完成尚未提交的表单。跨地区协作请以原始时间和案件证据为准。

Choose **UTC** in the header to compare event times in another time zone. The original stays visible beside the local date, clock time, effective offset and zone. Choose **Original only** to revert. Applying a change refreshes the view. Finish pending forms first and use the original evidence for handoffs.

| 原始证据 · Source | 纽约值班团队 · America/New_York |
|---|---|
| 2026-11-01 05:30:00 UTC | 2026-11-01 01:30:00 UTC-04:00 |
| 2026-11-01 06:30:00 UTC | 2026-11-01 01:30:00 UTC-05:00 |

两次操作相隔一小时。若只写当地钟点，工单中会出现两个相同的时间。对照仅改变调用显示函数的时间字段。原件、输入框、审批范围、金额、账单、业务日历、导出、API 与推断顺序均保持不变。小数秒精度以原始值为准。没有明确偏移的时间不做换算。

The two events are an hour apart. Both local clocks read 01:30. Comparison applies to formatted event timestamps. Original records, input fields, deadlines, approvals, amounts, billing periods, business calendars, exports, API results and event ordering stay unchanged. Read fractional seconds from the original. Times without an explicit offset are left alone.

## 语言和回退 · Language and fallback

- 工作台提供英文和简体中文。地址中的单一 `lang` 优先，其次采用浏览器偏好。繁体中文等未覆盖的文字系统显示回退提示。可手动切换，不将内容发送给翻译服务。
- 在本机地址后使用 `?lang=zh-Hans&tz=Asia%2FShanghai#cases` 或 `?lang=en&tz=America%2FNew_York#home`。设置只保留在页面地址。登录往返会临时携带同一标签页内的显示偏好。不要转发本机登录回调地址。
- 时区取自浏览器支持的 [IANA 地区规则](https://www.iana.org/time-zones)。日历和偏移以事件时点为准。未知或重复的时区参数会显示提示并回到原始时间。采用最新浏览器与地区规则更新，在当地规则调整后复验。显示时区不改变数据所在地或法律适用范围。
- [语言选择与时区实现](../../go/internal/enterprise/workbench/web/preferences.js) 使用 [Intl.Locale](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Intl/Locale/maximize) 和 [Intl.DateTimeFormat](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Intl/DateTimeFormat/DateTimeFormat)。

English and Simplified Chinese are available. A single explicit `lang` takes priority over browser preferences. Users see a notice for unavailable languages and scripts. Language selection runs locally. A page address can carry `lang` and `tz`, as in the examples above. Sign-in temporarily preserves the initiating tab's display choices. Keep callback URLs private. Unsupported or duplicated time-zone parameters fall back to the original times with a notice. Regional rules come from the browser. Update the browser and repeat checks when time-zone rules change. Display preferences have no bearing on residency or legal scope.

## 合成退款交接 / Synthetic refund handoff

打开风险列表中的 [T-17](refund-review.md)，确认当前报告和本轮接手人。**下载交接事实**会先复查授权和最新版本。切换语言、对照时区、换到另一个国家值班或复算假设都不会修改报告。交接截止是当前责任人的工作期限，审批有效期由业务证据另行说明。已逾期仍显示原期限。进入下一轮后不会沿用上一轮的分派。个人已读只影响自己的提醒。

Open [T-17](refund-review.md). Check the current reported values and the active assignment. **Download handoff facts** checks the current grant and revision again. A deadline belongs to the handoff, separate from approval expiry. An overdue deadline remains visible. A new round does not inherit the previous assignment. Changing language, time zone, personal read state or replaying a comparison leaves the original unchanged.

| Native / 原始记录 | Inbox and case / 收件箱与案件 | Handoff JSON / 最小交接 |
| --- | --- | --- |
| Root task | `T-17` | `root_task_id` = `"T-17"` |
| Decision | Authorization violated / 已确认违规 | `decision` = `"violated"` |
| Approved limit | 100.00 CNY | `limit_minor` = `"10000"` |
| Gross / net | 120.00 CNY / 120.00 CNY | `gross_minor`, `net_minor` = `"12000"` |
| Historical excess | 20.00 CNY | `historical_excess_minor` = `"2000"` |
| No ledger | Unknown / 未知 | Empty strings for totals / 合计字段为空字符串 |
| Effective and known | 10:10 UTC on Dec 20, 2026, 15:40 UTC+05:30 | `at`, `known_at` = `"2026-12-20T10:10:00Z"` |

The example covers a **local inbox**. No report is forwarded to a recipient. Each original stays in the workspace. The export is a compact display record with no raw evidence or action authority. The CLI produces the native facts. Current assignment data comes from the workbench journal. Complete linguistic and accessibility review remain separate tasks.

本次对照由 CLI 产生原生报告，工作台补入当前分派和期限。只验证了本地收件箱。交接数据不能作为新的审批、关单依据或独立复核原件，系统不会自动发给外部人员。界面保留来源时间，另列当地时间和偏移。浏览器可能把 `Asia/Kolkata` 显示为等价的 `Asia/Calcutta`。金额和任务标识独立固定文字方向。已验证 `9007199254740993` 分显示为 `90071992547409.93 CNY` 的格式化边界，原生导入限额仍按各自契约。

## 核验 · Checks

在仓库根目录运行 `node --test scripts/workbench-preferences.test.mjs`。使用 Node 24 与完整 ICU。测试覆盖文字系统、请求顺序、无效参数、半小时偏移、跨日、夏令时重复钟点和回调后允许保留的字段。

Run `node --test scripts/workbench-preferences.test.mjs` with Node 24 and full ICU. The tests cover script selection, invalid inputs, half-hour offsets, day changes, repeated hours and the fields retained across sign-in.

浏览器测试使用合成内容。长文本、方向混排和键盘检查属于布局回归。其他语言、从右到左的完整交互、屏幕阅读器与无障碍合规仍需专门验收。[全球企业要求](global-requirements.md)

Browser checks use synthetic content. Expanded labels, mixed directions and keyboard navigation exercise layout. Other languages, full right-to-left workflows, assistive technology and accessibility conformance require separate review.
