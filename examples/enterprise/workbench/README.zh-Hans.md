# 打开本地风险工作台

[English](README.md) · [产品首页](../../../README.zh-Hans.md)

在仓库根目录打开 Bash 或 Windows 上的 Git Bash，复跑合成报告，再启动工作台。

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

本地工作台启动时只读加载清单列出的 Go 报告，报告更新后重启即可加载新数据。当前验收使用本地合成报告和单操作方模式。无需复跑时，也可保存[静态案例演示](demo.html)后直接打开。
