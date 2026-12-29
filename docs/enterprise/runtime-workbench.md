# 本机运行时工作台 / Local runtime desk

[本机服务 / Service](runtime-service.md) · [执行前核对 / Preflight](preflight.md) · [实时资产中心 / Live assets](runtime-assets.md) · [增量关联 / Durable correlation](runtime-correlation-index.md)

已具备获准来源和独立消费者登记的用户，可按[现场工作区](field-workspace.md)初始化自己的本机运行时。现场浏览器入口需要 `enable_field_workspace`，连接后只使用当前授权范围，合成默认值会隐藏。现场容量、数据保护与独立来源有效性按实际部署验收。

An operator with approved sources and independently registered consumers can initialize a [field workspace](field-workspace.md). The local browser desk requires explicit `enable_field_workspace`, uses the current authorized scope and hides synthetic defaults. Field capacity, data protection and independence of sources are verified per deployment.

## 用现有演练开始 / Start with the existing exercise

在包含 `--serve-demo` 的版本中，一条命令可初始化、填入并实际启动一份新合成工作区。命令默认选择随机本机回环端口，打印工作台地址及私有凭据文件位置。解压套件后运行，Windows 使用 `catchclaw-runtime.exe`。

For versions with `--serve-demo`, one command provisions, seeds and serves a new private synthetic workspace on a randomly selected numeric loopback port. Open the printed desk URL and use the individual consumer token from the printed private file.

```sh
./catchclaw-runtime --serve-demo ../runtime-desk-demo
```

本机开发者也可直接运行 `go -C go run ./cmd/catchclaw-runtime --serve-demo ../runtime-desk-demo`。目录必须为新目录；按 Ctrl+C 正常停止。正式现场按[独立登记](field-workspace.md)初始化。

## 分步演练 / Separate setup and serving

在仓库根目录执行下列命令。演练目录应当是新的、受控的本机目录。下面的第一条命令使用临时回环服务，写入十份合成导出和四张核对回执，验证重启与重投后退出。第二条命令打开同一份持久状态。

Run these commands from the repository root. Use a new private exercise directory. The first command starts a temporary loopback receiver, records ten synthetic exports and four reviews, verifies restart and replay, then exits. The second opens the same state.

```sh
go -C go run ./cmd/catchclaw-runtime --exercise-demo ../runtime-desk
go -C go run ./cmd/catchclaw-runtime --config ../runtime-desk/config.json --state ../runtime-desk/state --listen 127.0.0.1:8080
```

打开 [http://127.0.0.1:8080/runtime/](http://127.0.0.1:8080/runtime/)，保留末尾斜线。若端口忙，改用 `--listen 127.0.0.1:0`，按启动输出的实际端口打开 `/runtime/`。仅使用本机合成材料，勿接入生产、客户或外部服务，也不要通过代理转发。

Open [http://127.0.0.1:8080/runtime/](http://127.0.0.1:8080/runtime/) with the trailing slash. If busy, use `--listen 127.0.0.1:0` and the printed port with `/runtime/`. Keep this exercise local, synthetic and direct. Do not forward the service, use production credentials or load customer records.

| 输入 / Input | 本次演练 / Exercise value |
| --- | --- |
| 消费者 ID / Consumer ID | `reviewer-demo` |
| 授权代次 / Generation | `1`，见 `runtime-desk/config.json` 的 `consumers` / check the consumer grant in that file |
| 演练令牌 / Demo token | 仅在本机查看 `runtime-desk/demo-credentials.json`，输入 `consumers` 下的 `reviewer-demo` 单个值 / enter only the corresponding individual token, never the file or a source token |

消费者与来源的演练凭据有效期为一小时。默认演练的来源新鲜度上限为 1,200 秒，核对还检查来源自身的截止时间。请及时完成。证据过时后应另建新目录演练。不要更改时钟，也不要将凭据写入网址、命令行、截图、工单或版本库。

Demo consumer and source credentials last one hour. The exercise uses a 1,200-second freshness bound. Each review also checks source cutoffs. Complete it promptly. Use a new exercise directory when data ages out. Keep the system clock unchanged and credentials out of URLs, command lines, screenshots, tickets and version control.

## 逐步核对 / What to check

| 页面 / View | 预期结果 / Expected result |
| --- | --- |
| 来源状态 / Live sources | `reviewer-demo` 可见 10 路，`crm-reader` 可见 7 路。最近接收时间以服务端为准，缺首批、序号中断、过时、授权失效均列为待处理。 / Reviewers see ten sources. The CRM reader sees seven. Missing first receipts, sequence gaps, aging and inactive grants need attention. |
| 授权核对 / Authorization | 选“填入 60 元样例”，检查范围 `prod-sim / crm-a` 后提交。原有 1 笔 4,000 分，提议 6,000 分，核对结果 `allow`。选 60.01 元样例并核对，得到 `deny` 和 `amount_limit_exceeded`。 / Use the ¥60 example for the named scope. One prior settlement of ¥40 leaves ¥60 within the limit. The second example exceeds it by one fen. |
| 跨平台关联 / Correlation | 填入 `enterprise-order-9`，先保留两个截止时间为空。结果 `linked`，两个平台、一次委托、两次调用和两个独立业务影响。即使交易标识同为 `tx-1`，也要按连接器分别查看。 / Leave both cutoffs blank. Inspect two platforms, one delegation, two calls and two independently reported effects. The same native transaction ID appears in both connectors. |
| 我的回执 / My receipts | 展开回执和结果标识，核对范围、时间、配置修订和快照代次。若只执行上述三次核对，演练初始化的 4 条加上新 3 条，共 7 条。 / Expand receipt details for scope, time, config revision and generation. Only those three reviews bring the four existing entries to seven. |
| 断开连接 / Disconnect | 使用 `crm-reader`、代次 `1` 及其独立令牌重新连接。看不到上一账户的回执，跨平台核对应被拒绝。 / Reconnect as the CRM reader with generation 1 and its own token. Other consumers’ receipts stay out of view. A cross-platform request is forbidden. |

**空库到达证据。** 若要先看缺证，另起一次演练，将上方 `--exercise-demo` 换成 `--init-demo`，换用新目录并启动服务。首次核对应挂起，关联应待补证。由另一终端按[本机接口示例](runtime-service.md#调用本机接口--local-api-exercise)发送十份导出，注意目录与端口。来源更新会清掉旧结论。再次手动核对，观察结果变化。该接口示例本身也会生成回执。

**Start empty.** Replace `--exercise-demo` with `--init-demo` for another fresh directory. Start the service. The first proposal returns `hold` and correlation returns `pending`. In a separate terminal follow the [local API exercise](runtime-service.md#调用本机接口--local-api-exercise) to publish ten exports, matching its directory and port. Changed source heads clear the previous results. Resubmit manually. The API exercise itself creates additional receipts.

## 如何理解结果 / Reading the results

- 来源页每 5 秒轮询。可暂停、手动刷新或仅看待处理。切换到后台暂停定时轮询，回到页面重新读取。默认显示服务器原始 UTC 时间。连接后可选择「同时显示本地时间」，在来源、资产、关系、授权核对、关联与回执的原始时间旁附加浏览器时区名称和该历史时点的 UTC 偏移；原始时间（含小数秒精度）和 UTC 查询输入保留。此显示选项仅在当前连接有效，无额外请求。近期收到的旧批次仍可能无法支持核对。原始快照的 `complete` 仅指本次有界提取没有被截断。增量核对的 `coverage` 另外列出各来源已提交的连续收据序号、所选业务窗口序号、接收时间和摘要。两种覆盖都不能证明上游已报送所有事实。旧服务没有该字段时不推断增量覆盖。
- 授权核对只提交提议，金额用正整数最小单位。改动内容应使用新请求 ID，原 ID 绑定其他提议时会出现冲突。重复提交同一提议会重新核对并产生新回执。用量未知时不会显示为零。`deny` 和 `hold` 都应停止。`allow` 仅表示核对时的结果，截止时间不含端点。页面不会执行操作、调用准入端点或预留额度。历史准入回执只说明当时的记录。
- 关联只接受已登记根任务及覆盖全部所需范围的权限。可选填两个 UTC 截止时间，分别回答业务何时发生和接收方何时知道。获知时间不得早于业务截止，二者不得晚于服务快照。工具成功和独立业务结果分开计数。`pending` 的零值无法证明没有影响，`linked` 仍需单独判断授权、损失和修复。
- 只列出当前消费者在当前授权范围内最近至多 100 张回执。达到接口读取上限时页面会提示。网络错误时先核对个人回执，避免误判上次请求是否完成。页面不会自动重试提交。无权限的操作单独提示，401 会清除页面会话。服务无法读取时暂停核对。关联范围内来源状态变化或放行窗口到期后应重新提交。
- 页面的凭据只保存在当前页面内存，通过同源 HTTP 请求头提交，不放入 URL 或浏览器存储。断开、重新载入或离开页面清除会话。请勿让浏览器或扩展代存。服务端的演练文件、来源事实和回执独立持久化。停止后可用同一配置和状态目录重启。关闭页面即可退回原有 API 客户端，无需迁移或清理历史。

The desk polls every five seconds after a read finishes while visible. Pause it, refresh manually or filter for sources needing attention. Returning to the tab refreshes the status. The desk shows the original server UTC timestamps by default. After connecting, choose **Also show local time** to append the browser time zone and historical UTC offset in source, asset, relation, authorization, correlation and receipt views. The original precision and UTC query inputs are retained. The preference lasts for the connection and uses no additional requests. Recent receipt of old evidence does not make the evidence current. Raw `complete` reports whether bounded extraction fit. Incremental coverage, when supplied, separately lists each committed receipt prefix, selected business sequence, receipt time and digest. Neither proves producer completeness. Older results without `coverage` do not establish incremental coverage.

Use positive integer minor units for money. Changing the proposal requires a new request ID. Reusing an ID with changed content produces a conflict. Checking the same proposal again recomputes it and creates another receipt. Unknown usage stays unknown. Stop on `deny` or `hold`. An `allow` describes the review instant, with an exclusive expiry. This desk does not execute a tool, request admission or reserve funds. Past admission receipts are historical metadata.

Correlation uses a registered root and permission for every required scope. The optional UTC cutoffs distinguish when an event occurred from when the receiver learned of it. Knowledge must be at or after the effective cutoff. Neither can exceed the service snapshot. Call success and independent effects have separate counts. Zero visible outcomes under `pending` do not establish no impact. A `linked` result cannot establish authorization, loss or repair.

The service returns at most 100 recent receipts for the current consumer and authorized scopes. A notice marks a limited read. After a transport error, check receipts before resubmitting. The browser never retries a submission automatically. A denied capability shows an operation-specific message. HTTP 401 clears the session. An unavailable service suspends review. Check again when source heads change or a decision window expires.

Credentials stay in page memory and travel only as same-origin HTTP headers. The desk places none in URLs or browser storage. Disconnect, reload or leave the page to clear the session. Decline password-manager or extension storage. The service independently persists demo files, evidence and receipts. Stop and restart with the same state and configuration. Close the page to return to the API client without migrating or deleting history.

## 复验 / Reproduce

本地合成走查使用 Go 1.27.5、Node.js 24 及已安装的 Chrome。默认 Go 测试不启动浏览器。显式开启的浏览器测试直接挂接真实的 `runtimeapi.Open`，由 Go 测试夹具发布来源，使用私有临时配置和随机回环端口。消费者令牌通过匿名管道传给测试进程。测试不读取日常浏览器配置，不输出令牌或页面内容。

Use Go 1.27.5, Node.js 24 and an installed Chrome. Regular Go tests skip the browser. The opt-in exercise runs the actual `runtimeapi.Open` service on a random loopback port with a fresh temporary profile. Only the Go fixture publishes synthetic evidence. Test consumer tokens travel via an anonymous pipe. The test avoids existing browser profiles and prints no page contents or tokens.

```sh
go -C go test -mod=readonly -count=1 ./internal/enterprise/runtimeweb
go -C go vet -mod=readonly ./internal/enterprise/runtimeweb
node --test go/internal/enterprise/runtimeweb/testdata/runtime-test.mjs
```

**Windows PowerShell**

```powershell
$env:CATCHCLAW_RUNTIME_BROWSER = "1"
$env:CATCHCLAW_RUNTIME_CHROME = "C:\Program Files\Google\Chrome\Application\chrome.exe"
go -C go test -mod=readonly -count=1 -v -run '^TestRuntimeBrowser$' ./internal/enterprise/runtimeweb
```

**Linux**

```sh
chrome="$(command -v google-chrome || command -v chromium)"
CATCHCLAW_RUNTIME_BROWSER=1 CATCHCLAW_RUNTIME_CHROME="$chrome" \
  go -C go test -mod=readonly -count=1 -v -run '^TestRuntimeBrowser$' ./internal/enterprise/runtimeweb
```

本机 Windows 走查覆盖中英文、320 和 1,366 像素宽度、键盘登录、十个来源从空库到达、两种账户、同一请求内容冲突、重复点击、回执、关联、HTTP 403、401 及断开重连。故意跳过第 2 批并以新批次标识送第 3 批，验证断流和旧结论清除。另模拟一次状态读取失败并恢复。这些检查仅针对合成演练。

The local Windows exercise covers English and Simplified Chinese, 320 and 1,366 pixel widths, keyboard sign-in, ten arrivals into an empty receiver, two consumers, conflicting proposals, duplicate clicks, receipts, correlation, HTTP 403, HTTP 401 and reconnect. Sending a distinct third batch while skipping the second verifies a gap and clears the previous decision. One failed status read tests recovery. All checks use synthetic data.

### 表格无障碍 / Accessible evidence tables

窄屏下来源、资产和关系表格以逐行卡片展示，同时在浏览器无障碍树中保留表格、列标题与单元格结构。表格以对应的中英文标题命名，卡片视觉列名不会在单元格中重复朗读。证据折叠项的无障碍名称包含来源、资产及适用的关系和端点。使用 Tab、Enter 可从跳转链接进入主内容并打开证据折叠项。上方 Chromium 测试直接核对 320 和 1,366 像素宽度的无障碍树、两语言名称和键盘焦点。现场模式测试采用独立登记的本机合成来源。真实辅助技术与独立用户试用仍需单独验收。

On narrow screens, the source, asset and relation tables display as row cards while retaining table, column header and cell roles in the browser accessibility tree. Localized headings identify the tables. The visual card headings are excluded from each cell's accessible content. Evidence disclosures identify the source, asset and applicable relation and endpoint. Tab and Enter exercise the skip link and evidence disclosure. The Chromium test above inspects the accessibility tree at 320 and 1,366 pixels, localized names and keyboard focus using synthetic data, including separately registered sources in field mode. Actual assistive technology and independent user trials require separate acceptance.

现场资产浏览器走查在启用自动刷新时，等待资产名称、分类、生命周期补证及登记关系同时出现在同一个已结束请求的页面快照中。随后使用页面的自动刷新开关等待进行中的请求结束，手动刷新并再次核对完整快照，再检查两个屏宽的无障碍树、双语标签和键盘。两次快照核对均有明确的时间上限，避免自动刷新重建表格时将不同页面状态混用于验收。已经启动的走查失败仍为失败。

本地时间的 JS 契约测试使用 `America/New_York` 冬季、夏季与跨日的固定时点，验证偏移、日期和不可用时区回退。Chromium 合成走查使用相同时区，验证原始 `time` 元素、无额外请求的显示开关、320 像素重排、两语言显示以及断开后重置。独立用户的本地时区及辅助技术体验仍为单独验收条件。

The local-time contract checks fixed winter, summer and cross-date instants in `America/New_York` plus unavailable-zone fallback. The Chromium synthetic journey overrides the browser to that zone and checks the original `time` elements, request-free toggle, 320-pixel reflow, bilingual display and reset on disconnect. Independent local-time and assistive-technology trials remain separate gates.

本地时区随连接采集，两种语言使用同一时区。如果在连接期间修改系统时区，断开并重新连接后采集新时区。Chromium 走查在启用本地时间时改为 `Asia/Shanghai`，核对同一连接仍采用先前时区、断开重置开关、重新连接后两种语言均显示新时区，保留原始时间。

The connection captures its display time zone; both languages use that zone until disconnection. If the browser's time zone changes, disconnect and reconnect to use the new zone. The Chromium journey changes to `Asia/Shanghai` while local time is enabled, verifies the prior zone stays consistent until disconnection, then verifies the reset toggle, both languages in the new connection and the original timestamp.

The field asset journey waits for all asset names, classification and lifecycle-review labels, and the registered relation in one idle browser snapshot while automatic polling is enabled. It pauses polling using the desk control, lets in-flight work settle and explicitly refreshes before requiring the same complete snapshot for accessibility at both widths, localization and keyboard assertions. The readiness checks are bounded. A started journey still fails on any unmet assertion.

资产或关系证据在刷新、更改语言或授权失效时重新发布。如果原有证据控件被移除，键盘焦点移到对应标题。使用键盘启动资产分页时，焦点移到更新后的资产标题，保留其他正在使用的控件焦点。如果服务状态或资产权限不可用，工作台清除资产和关系证据；当前位于资产中心时返回来源状态，原焦点位于资产区域时移到对应导航按钮。恢复后重新进入资产中心，使用当前授权证据。

When refresh, language change or authorization changes replace asset or relation evidence, focus moves from a removed evidence control to the corresponding heading. With keyboard-initiated asset pagination, the asset heading receives focus when the triggering control is affected. Unrelated focus is preserved. If service status or asset access is unavailable, the desk clears the asset and relation evidence and returns from the asset view to the source view. Focus within the asset view moves to the current navigation button. To resume after recovery, enter Assets and review currently authorized evidence.

在同一资产页切换中英文时，工作台保留已读取的版本历史、当前历史分页及展开的证据和回执，并重新翻译可见标签。切换语言不再重新查询历史。正在读取的历史只在相同会话、相同资产页及对应资产仍可用时显示，页切换、查询修改、权限撤销、服务失效或退出后清空旧证据。本机合成浏览器走查在历史及原始回执展开时切换中英文，并在暂停另一资产的首次历史读取期间切换语言，核对原始时间、来源批次、观测标识及实际请求数。该走查还验证更换资产页面后删除历史。

Changing the language on the same fixed asset page retains the retrieved version-history page and expanded evidence and receipt disclosures, with localized display labels. A language change makes no additional history request. An in-flight history read can publish only for the same active session, asset page and asset. Page replacement, query edits, revoked access, unavailable service and disconnection remove the old evidence. The local synthetic browser exercise switches both languages with the history and original receipt open, then switches during a held first history request for a different asset. It compares the original timestamps, source run and observation identifiers and actual request counts, then confirms that asset page replacement clears the history. See [the failing baseline](benchmarks/ap-asset-history-language-before.txt), [the intermediate test selector failure](benchmarks/ap-asset-history-language-intermediate.txt), [the corrected browser journeys](benchmarks/ap-asset-history-language-final.txt) and [the local contract tests](benchmarks/ap-asset-history-language-contracts.txt). The intermediate witness selector was narrowed to the nested receipt disclosures to exclude localized labels from the comparison of original receipt identifiers.

资产新鲜度走查使用 15 秒本机合成来源新鲜度阈值。先打开实际资产历史和原始回执的键盘折叠项，仅等待时间跨过阈值并执行状态刷新，不增加收据或修改配置。两路来源从 fresh 转为 stale，工作台更新覆盖提示，同一资产页、历史查询次数、已打开回执及焦点保持一致。随后撤销拥有该资产的来源登记，刷新时撤下资产及历史，焦点回到资产标题。检查覆盖 320 和 1,366 像素宽度。

The `field_asset_freshness` browser journey uses a 15-second receipt-age limit with local synthetic registrations. It opens the actual asset history and a receipt disclosure using the keyboard, then refreshes status across the natural freshness threshold without accepting another receipt, changing configuration or changing the clock. The coverage notice becomes stale while the fixed page, history request count, disclosed receipt and focus are preserved. Withdrawing the selected inventory source subsequently removes the evidence and restores focus to the asset heading. The 320- and 1,366-pixel journey covers this boundary separately from the existing field-mode and synthetic journeys. See [the original failing browser test](benchmarks/ap-asset-freshness-browser-before.txt), [the final 18 checkpoints](benchmarks/ap-asset-freshness-browser-final.txt), [JavaScript contract tests](benchmarks/ap-asset-freshness-js.txt) and [related package tests](benchmarks/ap-asset-freshness-packages.txt). All use independent local synthetic inputs.
