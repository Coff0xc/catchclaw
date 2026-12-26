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

## 核验 · Checks

在仓库根目录运行 `node --test scripts/workbench-preferences.test.mjs`。使用 Node 24 与完整 ICU。测试覆盖文字系统、请求顺序、无效参数、半小时偏移、跨日、夏令时重复钟点和回调后允许保留的字段。

Run `node --test scripts/workbench-preferences.test.mjs` with Node 24 and full ICU. The tests cover script selection, invalid inputs, half-hour offsets, day changes, repeated hours and the fields retained across sign-in.

浏览器测试使用合成内容。长文本、方向混排和键盘检查属于布局回归。其他语言、从右到左的完整交互、屏幕阅读器与无障碍合规仍需专门验收。[全球企业要求](global-requirements.md)

Browser checks use synthetic content. Expanded labels, mixed directions and keyboard navigation exercise layout. Other languages, full right-to-left workflows, assistive technology and accessibility conformance require separate review.
