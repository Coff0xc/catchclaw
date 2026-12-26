# 键盘复核 · Keyboard review

[工作台](../../examples/enterprise/workbench/README.zh-Hans.md) · [Browser checks](browser-acceptance.md) · [Test journey](../../scripts/workbench-keyboard.mjs) · [#194](https://github.com/Coff0xc/catchclaw/issues/194)

打开空的本机合成工作区。以下操作只使用键盘。页头语言按钮可在中文和英语之间切换。先完成正在录入的表单，切换语言会重新绘制页面。

Start in a fresh local synthetic workspace. Use Tab or Shift+Tab to move between controls and Enter to activate the focused item. Finish editing a form before switching languages.

| 操作 | 预期焦点或结果 | Keyboard path and expected result |
| --- | --- | --- |
| 在首页按 Tab，然后回车 | 跳过导航，焦点到正文，读出当前页名称 | Use **Skip to content**. The main landmark takes its name from the page heading. |
| 找到 **加载合成样例** 并回车 | 10 份报告生成 14 个案件。焦点在回执，下一项是 **查看 support-mcp** | Activate **Load sample**. Focus moves to the status message. Tab to **Open support-mcp**. |
| 激活 **复算修复结果** | 复算 1 建议关单，页首保留后来的重开状态 | **Verify the repair**. The first run recommends closure. The case header still shows the later recurrence. |
| 用 Shift+Tab 找到 **复算并纳入随访** | 复算 2 显示案件已重开。两个结果可在复算记录分别复查 | **Verify with follow-up**. The second result reports a reopened case. Check both runs in history. |
| 在输入框外按 `/`，输入 `tools schema`，下箭头后回车 | 打开工具变更。加载样例，查看受影响任务，再沿返回链接回到变更 | Open **Tool changes** from search and load its own sample. Open one task and return to all changes. |
| 选择 **缺一条依赖边**，运行对照后返回 | 扩大复核新增三项。返回后已发布的结果仍为零项新增 | Choose **Incomplete dependency** and **Run comparison**. Three extra tasks enter review. Returning restores the active report. |

## 自动化复现 · Run the automated journey

仓库根目录使用 Node 24 和本机 Chrome。把程序路径换成当前设备的可执行文件。也可以运行默认完整浏览器测试。检查只启动隔离的本机合成会话。

From the repository root, supply the path to the extracted standalone binary. The normal browser workflow also runs this journey against its packaged Linux build.

```sh
node scripts/workbench-smoke.mjs --bin /path/to/catchclaw-workbench --keyboard-only --screenshots
```

本机 Windows、Chrome 159 的专项运行中，中文和英文各 73 次按键、26 个焦点检查点。对首个样例导入请求模拟一次传输失败，确认无案件写入，焦点在错误提示，后退至原按钮重试。成功导入和两次复核均经过 Go 内核。测试同时检查无色阅读、桌面与移动布局、683 像素回流、两倍视觉放大下的随访按钮、320 像素模拟右到左布局和工具变更返回路径。`summary.json` 中的 `cases.keyboard` 按顺序记录浏览器返回的角色和名称，只使用合成内容。

In the Windows run with Chrome 159 each language took 73 keystrokes and 26 focus checks. A simulated transport failure leaves the workspace empty. The successful retry and both reviews use the real Go service. The test inspects the browser accessibility tree, focus visibility, monochrome output, narrow reflow and simulated RTL. It checks the follow-up control in a 2× visual viewport. Visual scaling, reflow and text direction are separate checks.

## 人工验收 · Human sign-off

按实际组合记录操作系统、浏览器、读屏器与版本、语言、缩放倍率、操作、所听内容及差异。重点检查状态只播报一次、加载失败可重试、历史结论与当前案件状态可区分、缩放和高对比度下焦点不被遮挡、禁用操作及原因可知。退出后不能读到上一位操作人的材料。

For each supported combination record the OS, browser, screen reader, language, zoom, action, spoken message and any discrepancy. Listen for duplicate or missing announcements. Distinguish historical decisions from current state. Check keyboard recovery after errors, visible focus at browser zoom, system contrast settings and the removal of prior session details after logout.

**仍待人工验收。** 本测试未运行真实辅助技术，未证明母语 RTL 质量或标准符合性。 These automated checks do not establish screen reader behavior, native RTL support or conformance. The review uses W3C guidance on [focus order](https://www.w3.org/WAI/WCAG22/Understanding/focus-order.html), [visible focus targets](https://www.w3.org/WAI/WCAG22/Understanding/focus-not-obscured-minimum.html), [status messages](https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html), [reflow](https://www.w3.org/WAI/WCAG22/Understanding/reflow.html) and [color](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color.html).
