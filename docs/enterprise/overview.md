# Risk overview · 风险概览

[工作台](../../examples/enterprise/workbench/README.zh-Hans.md) · [本地权限与存储](local-workspace.md) · [验收目标 #127](https://github.com/Coff0xc/catchclaw/issues/127)

## 第一次值班

打开交互工作台。没有报告时，可以选三种起点。

1. **直接加载合成样例**。无范围限制的演练会出现 14 个原案。最上面先看到两项修复后复发，再看到退款任务 T-17。点案件名可以核对原始报告、人员交接和历次复核。一个范围内只能载入匹配的样例，两个演练租户的数据不会在受限会话中相互混入。
2. **导入自己的 Go 合成报告**。选择报告文件，可以一次多选。不要上传客户数据、访问令牌、目录清单或未脱敏的模型对话。导入失败后原来的工作区仍可用。
3. **按场景核查**。在新的无范围限制工作区选择网关策略变化，结果为已核实 4/5、待补 1、额外线索 1。在另一空工作区按顺序载入供应链公告、升级和回退，最后一批仅出现 mcp-live 一项重开。已经载入全部历史的工作区始终按最新判断显示，不会因重放发现报告退回过去。

## 再次值班

- **本次变化**按最近一批成功增加原件的提交展示变化。导入时间是本地事务时间，各行标明事实时间，晚到证据另列可用时间。证据状态按各自的有效截止点计算。调度轮次、专项核对和案件不会合计为一个数字。
- 同案只显示一条。先处理复发和有独立结果的业务违规，随后是其余确认风险、缺证、复核、持续观察。数字卡可切换到该类的完整当前清单。分派超时按当前轮次和截止时间判断，未认领线索从首次观测起计时，单独按时间排序。
- **我的未读**跨批次保留。用户明确标为已读后，仍可在全部案件里查阅。相同材料、历史浏览、纯时间刷新不会重复提醒。新证据改变判断、有效配置、责任人或证据覆盖会产生新提醒。晚到的历史记录如果改变了当前判断，也应提醒。
- 已读标记只绑定当前范围的本地用户名、角色、案件和版本。更换用户或角色不会复用别人的阅读进度。未启用身份策略时，浏览器共享单个本机身份。使用 `--state` 才能在服务重启后保留进度。旧版记录没有变化清单时，通过当前首条事件找回原提交，默认未读。
- 概览的检查轮次、来源和案件来自同一提交快照。后台继续运行，重新打开或点击刷新可读取最新结果。没有接入来源时显示未知。已过期的来源、缺少回执的入口和待核部署仍需有人跟进。

## Operator guide

The interactive app starts at `#home`. `#cases` and all prior links remain available. Manifest mode opens the read-only case list. Load the built-in exercise, import synthetic report files or select a guided investigation. The unrestricted exercise contains 14 cases. A scoped session only loads matching reports. Use a fresh workspace for a step-by-step advisory or gateway replay.

**Latest batch** shows current findings changed by the last successful addition of reports. Reopenings and confirmed business anomalies come first. Other confirmed risks, incomplete evidence, review and monitoring follow. Each case occupies one row. The filters above the inbox apply across all current cases. Source coverage has its own cutoff. Dispatch rounds, leads, deployment reviews and separate investigations retain their own denominators.

**Unread** spans batches. Explicit read markers apply only to the current actor name, role, case and revision in this workspace. Without an access policy all browsers share one local identity. A stale action returns HTTP 409. Retrying the same marker is idempotent. Read markers cannot acknowledge ownership, confirm a fix or close a case. With `--state` they survive a restart. Pre-existing journals recover the original publication time from the leading event.

The view is a consistent local snapshot. Reload or refresh to see new work. There is no push delivery or external ticket synchronization. All examples and imports are synthetic.

## Reproduce

```sh
cd go
go test -shuffle=on -count=3 ./internal/enterprise/workbench -run 'Overview|ReadingIs'
```

The tests cover simultaneous marks, restart, actor separation, migration, scoped access, read-only mode, older evidence, failed and repeated imports, a single reopened deployment, source coverage and priority ordering.
