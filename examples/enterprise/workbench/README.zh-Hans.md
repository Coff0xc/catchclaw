# 打开本地风险工作台

[English](README.md) · [产品首页](../../../README.zh-Hans.md)

## 第一次使用

**只使用合成数据。** 按[安装与校验说明](../../../docs/enterprise/workbench-packages.md)选择相应系统和架构的构建，解压后打开 **Start-CatchClaw**。浏览器只连接本机。CI 构建尚未正式签发。

已有完整 CLI 时可运行 `catchclaw risk workbench`。从仓库源码启动独立工作台时运行以下命令。

```sh
cd go
go run ./cmd/catchclaw-workbench --open
```

打开终端打印的本机网址。首次选择 **值班演练 → 开始演练 → 发起检查**。打开 `support-mcp` 看原案，回到演练后选择 **复核修复** 和 **执行随访**，观察修复通过后为什么又重开。接着核对额外入口的归属，再检查 `DEMO-MCP-01` 的三个部署。[七步手册](../../../docs/enterprise/guided-shift.md#zh)列出了每步的预期结果和中断后的继续方法。

![首次发起检查前的值班演练](shift-zh.png)

**完整样例**　在另一个空会话中选择 **加载合成样例**，再选择 **查看 support-mcp**。此时已包含后续修复和复发记录。下方脚本生成的 10 份报告共对应 14 个案件，5 个有复核记录，2 个已重开。

**另选演练**　要从公告开始，可在加载样例后打开 **供应链公告**，查找 **DEMO-MCP-01**。第一个部署已复发。第二个先确认是否仍运行上次受影响的版本，再决定是否升级。第三个还没有确认过版本。还可在空工作区选择[完整工作区、MCP 案件、共享服务或模型费用](../../../docs/enterprise/guided-exercise.md)。四项独立运行，MCP 案件用于避免重复统计同一次调用，共享服务用于区分两个 Agent。按 `/` [搜索页面](../../../docs/enterprise/workbench-modules.md)。

走完第七步，可在同一会话[核对两案与业务回执](../../../docs/enterprise/shift-impact.md#zh)。另开一个空白会话，可沿[超额 15 欧元的独立账本](../../../docs/enterprise/combined-checks.md#zh)找到支付团队，区分应对账的金额和另一个部署的权限偏差。

## 导入和保留进度

选择 **导入 Go 报告** 可多选 `risk behavior`、`perimeter`、`supply`、`perimeter-verify` 和 `supply-verify` 生成的合成 JSON。请跳过 `workspace.json` 和原始导出。请在**空工作区**开始，从[内置报告目录](../../../go/internal/enterprise/workbench/sample)选择文件，或先按下文运行重放脚本生成材料。先导入[发现报告](../../../go/internal/enterprise/workbench/sample/ingress-discovery.json)，再追加[修复报告](../../../go/internal/enterprise/workbench/sample/ingress-mcp-repair.json)和[复发报告](../../../go/internal/enterprise/workbench/sample/ingress-recurrence.json)。已经加载全部样例时，这三份材料都会判为重复。案件按生效时间和证据可用时间更新，导入顺序不影响最新状态。

每份报告最多 8 MiB，报告集合最多 32 份、合计 32 MiB。Go 校验格式、范围、时点、绑定和复核结论的一致性。导入不能证明来源真实。任一文件不合格则整批拒收。重复内容沿用首次收到的原件。刷新网页保留会话，默认内存模式在服务停止后清空。

需要跨重启保存案件和复算历史时，按[本地工作区说明](../../../docs/enterprise/local-workspace.md)启用 `--state`。标为临时的核对需重新加载。默认本机模式只有一名操作方。开启范围和角色限制后，材料必须符合当前策略。示例策略只接收 14 案中的 13 案，CRM 练习使用独立范围。

按[交接示例](../../../docs/enterprise/evidence-delivery.md)核对个人已读、接受分派和指定账号确认。另在 CRM 样例中试用[修复建议对照](../../../docs/enterprise/repair-drafts.md)。

若没有收到确认，请从 **风险列表 → 核对已导入的报告** 重新选择同一批材料。[只读核对](../../../docs/enterprise/import-receipts.md#zh)后再决定是否需要导入。最近写入也可能来自其他操作员。

## 从案件页复算

1. 打开 **support-mcp**，选择 **复算修复结果**。Go 内核按 12:21 UTC 的材料核对实际网关修订、独立外部观测和获准、未获准两种请求。此时建议关单。样例中已有更晚的随访，所以页首仍显示已重开。
2. 选择 **复算并纳入随访**。12:31 UTC 的证据显示策略回退，结论变为已重开。打开 **mcp-live** 也能复算版本升级及回退。**agent-admin**、**model-live**、**plugin-live** 有修复时点的材料。
3. 在 **复算记录** 查看每次完成的时间、来源、输入摘要和结论。点击记录查看对应的业务检查与原始报告。相同结果共用一份报告，每次成功返回结果都有独立记录，每案每次会话最多 256 次。退款任务 **T-17** 支持[单独复算和对照](../../../docs/enterprise/refund-review.md)。以 100 元审批对照两笔 60 元独立到账，试试重复回执、账本缺失、迟到撤权和冲正。对照结果不覆盖原案。

在 T-17 原案选择[核对退款轨迹](../../../docs/enterprise/refund-timeline.md#zh)，查看为何同一业务时点在收到新材料后会改判。八次核对使用两个只含内置合成事件的临时库，返回前清理，不追加复算历史。

**用自己的入口或供应链合成材料**　选择 **下载样例复核材料** 查看格式，然后用 **导入材料并复算** 上传单份 `catchclaw.workbench-review-input/v1` JSON，最多 8 MiB。内含同一范围的 `policy`、1–32 个原始 `exports`、单项 `change`、`before_at`、`at`、可选的 `follow_at` 和证据有效期 `max_age_ms`。时间使用 RFC 3339，证据可用时点与各自生效时点相同。材料中的输出目录不会被读取或写入。

试着在下载的材料里移除 `source_id` 为 `business` 的导出，再上传。结果会显示待补证据。若相同时点的已有报告结论不同，保留两份报告和冲突提示。范围或绑定不符的请求会拒收。所有操作仅在本机复核，不会修改部署或关闭外部工单。

## 独立复跑和只读查看

在仓库根目录打开 Bash 或 Windows 上的 Git Bash，复跑合成报告，再启动只读工作台。

```sh
out=$(mktemp -d)
(cd go && go build -o "$out/catchclaw" .)
bash examples/enterprise/workbench/replay.sh "$out/catchclaw" "$out"
"$out/catchclaw" risk workbench --reports "$out"
```

Windows 上可把命令里的二进制文件名改为 `catchclaw.exe`。打开命令打印的 `http://127.0.0.1:…/` 地址。退出时按 Ctrl+C。

- **风险列表**可按任务、部署、入口或责任人搜索，再按风险类型和结论筛选。
- **案件详情**可切换报告历史，查看来源覆盖、观测事实、引用和 Go 原始报告。
- **修复复核**展示变更、修复前后的结论、业务检查与后续复发状态。查看旧报告时，页首仍显示最新案件状态。

带 `--reports` 时只加载清单列出的文件，禁用网页写入。加上 `--check` 可直接输出标准化结果。也可保存[静态案例演示](demo.html)后直接打开。

维护样例时，用 Bash 和 jq 运行 `bash examples/enterprise/workbench/pack-material.sh "$out"` 可从入口和供应链的原始样例重建两份内置材料。离线 CI 会分别比对材料、报告和清单。
