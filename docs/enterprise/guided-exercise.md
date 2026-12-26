# Start an investigation · 从演练开始

Open the overview in a **fresh interactive workspace** as an operator or local administrator. Expand **Included analyses** before starting. The counts come from the running build. All reports and observations are synthetic. No customer authorization, production data or connection is needed.

打开新的交互工作区，以处置人员或本机管理员身份进入首页。展开 **查看演练内容** 核对当前版本的报告、分析项和临时材料。下面四项各自需要空工作区。要换一条路径，另开内存进程或改用新的状态目录，原目录留作复核。

| Exercise · 演练 | What to check · 核对重点 |
| --- | --- |
| Full workspace · 完整工作区 | Start with **support-mcp**. Compare the repair and the later rollback. Use **All work items** to distinguish cases, analysis findings and missing evidence. 打开首条复发案件，先看修复再看随访。专项观察保留自身来源和时点，不能与案件数相加推断风险数量。 |
| MCP cases · MCP 案件 | Open the ingress case and the supplier finding. They refer to the same two calls, two completed results and one confirmed delivery. Follow the references before counting affected customers. 从两起案件反查同两次调用，分别核对两个完成结果和一项独立送达，避免重复计数。 |
| Shared service · 共享服务 | Check two agents against the same deployment. Separate actual calls, business effects and independent delivery. 逐一核对两个 Agent 的部署与委托依据。清单中的配置不代表发生过调用。 |
| Model costs · 模型费用 | Check **router-live** and the five settled attempts. Compare the amount before and after settlement. Separate recovery from cost. 对照重试、独立计量、结算和故障恢复，确认正常恢复后仍计入历史费用。 |

**Load sample** keeps the original quick start for cases only. **Import Go reports** remains available for supported synthetic files. For scope-restricted sessions only exact matches are eligible. Some profiles disappear. The example-enterprise policy admits 13 of the 14 sample cases. The CRM example has a separate demo-eu boundary.

**加载合成样例** 只导入案件。**导入 Go 报告** 用于打开本地支持的合成报告。开启范围限制后，工作台跳过范围外材料，缺失必要材料的专项演练会隐藏。示例策略 example-enterprise 可加载 13 个案件，CRM 演练另属 demo-eu 范围。

## Two questions for a reviewer · 复核时再查两件事

1. Under **AI assets**, load the 21-asset catalog, open **support-mcp** and select **Trace paths**. Compare the 20 reachable assets with the three recorded calls. Change the depth to one. The warning explains which evidence you have yet to examine. 在 **AI 资产** 载入清单后，从 **support-mcp** 追踪路径。把层数改为一层，核对截断提示，再从 **mcp-live** 反查上游。
2. Open **Permission review** in an unrestricted local exercise or a workspace authorized for the CRM scope. Compare **Baseline** and **Verification**. Then use **Risk returns** to examine the follow-up. The [permission matrix](access-review.md) keeps missing approval evidence visible even if the other 17 combinations are known. 在 **权限修复** 核对变更前和回读时点，再查 **风险复发**。确认多余权限动作按 2、0、1 变化，审批缺证仍为未知。

## Publication and recovery · 写入与恢复

The browser sends only the profile and revision. Go evaluates the embedded inputs in dependency order. It checks the workspace and the current grant again at publication. A stale browser, failed analysis, cancelled transaction or competing click cannot leave partial state. Refresh to see what committed. No profile overwrites existing work.

默认内存模式退出清空。使用 `--state` 后，案件和可保存材料按原有日志恢复。临时核对在重启后需要重新载入，首页按最近 256 条记录提醒，完整可用性以各项当前材料状态为准。工作区中并列出现的材料不自动视作同一部署。要追查共享部署或模型费用，请使用各自的配套演练。

From `go/` run `go test -count=1 -run '^TestGuided' ./internal/enterprise/workbench` to verify stale, duplicate, revoked, interrupted, scoped and restart paths.
