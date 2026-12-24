# 打开本地风险工作台

[English](README.md) · [产品首页](../../../README.zh-Hans.md)

## 第一次使用

运行本地可执行文件 `catchclaw risk workbench`。从源码启动时，在仓库根目录执行以下命令。

```sh
cd go
go run . risk workbench
```

打开终端打印的本机网址。选择 **加载合成样例**，再选择 **查看 support-mcp**。同一案件里可以看到首次发现、修复和重开。内置样例来自下方脚本生成的 10 份报告，共 14 个案件，5 个有复核记录，2 个已重开。

选择 **导入 Go 报告** 可多选 `risk behavior`、`perimeter`、`supply`、`perimeter-verify` 和 `supply-verify` 生成的合成 JSON。请跳过 `workspace.json` 和原始导出。可以先导入 `ingress-discovery.json`，再追加 `ingress-mcp-repair.json` 和 `ingress-recurrence.json`。案件按生效时间和证据可用时间更新，导入顺序不影响最新状态。

每份最多 8 MiB，每个进程最多 32 份、合计 32 MiB。Go 校验格式、范围、时点、绑定和复核结论的一致性。导入不能证明来源真实。任一文件不合格则整批拒收。重复内容沿用首次收到的原件。刷新网页保留会话，停止服务会清空内存。仅限单操作方在本机使用合成材料。

## 从案件页复算

1. 打开 **support-mcp**，选择 **复算修复结果**。Go 内核按 12:21 UTC 的材料核对实际网关修订、独立外部观测和获准、未获准两种请求。此时建议关单。样例中已有更晚的随访，所以页首仍显示已重开。
2. 选择 **复算并纳入随访**。12:31 UTC 的证据显示策略回退，结论变为已重开。打开 **mcp-live** 也能复算版本升级及回退。**agent-admin**、**model-live**、**plugin-live** 有修复时点的材料。
3. 在 **复算记录** 查看每次完成的时间、来源、输入摘要和结论。点击记录查看对应的业务检查与原始报告。相同结果共用一份报告，每次成功返回结果都有独立记录，每案每次会话最多 256 次。退款行为案件目前只展示结果。

**用自己的合成材料**　选择 **下载样例复核材料** 查看格式，然后用 **导入材料并复算** 上传单份 `catchclaw.workbench-review-input/v1` JSON，最多 8 MiB。内含同一范围的 `policy`、1–32 个原始 `exports`、单项 `change`、`before_at`、`at`、可选的 `follow_at` 和证据有效期 `max_age_ms`。时间使用 RFC 3339，证据可用时点与各自生效时点相同。材料中的输出目录不会被读取或写入。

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
